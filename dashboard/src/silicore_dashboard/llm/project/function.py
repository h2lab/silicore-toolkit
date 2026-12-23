# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded function evidence from ELF symbols, DWARF and decoded instructions."""

from collections.abc import Callable
from dataclasses import dataclass
import re

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from ..contracts import JsonObject, JsonValue

MAX_GRAPH_FUNCTIONS = 128
MAX_GRAPH_EDGES = 64
MAX_SOURCE_LOCATIONS = 32
MAX_DWARF_ENTRIES = 100000


@dataclass(frozen=True)
class FunctionSymbol:
    """One defined function, with its normalized code address."""

    name: str
    address: int
    size: int
    section: int
    table: str


def function_symbols(elf: ELFFile, table: JsonValue) -> tuple[list[FunctionSymbol], bool]:
    """Collect a bounded set of defined function symbols, without guessing their sizes."""
    functions: list[FunctionSymbol] = []
    seen: set[tuple[str, int, int]] = set()
    for section in elf.iter_sections():
        if not isinstance(section, SymbolTableSection) or (
            table is not None and section.name != table
        ):
            continue
        for symbol in section.iter_symbols():
            index = symbol["st_shndx"]
            if symbol["st_info"]["type"] != "STT_FUNC" or not isinstance(index, int):
                continue
            if not 0 < index < elf.num_sections():
                continue
            address = int(symbol["st_value"])
            if elf.header["e_machine"] in ("EM_ARM", 40):
                address &= ~1
            key = (str(symbol.name), address, index)
            if key in seen:
                continue
            seen.add(key)
            if len(functions) >= MAX_GRAPH_FUNCTIONS:
                return functions, True
            functions.append(
                FunctionSymbol(
                    str(symbol.name), address, int(symbol["st_size"]), index, str(section.name)
                )
            )
    return functions, False


def source_locations(elf: ELFFile, address: int, size: int) -> JsonObject:
    """Read bounded DWARF line locations; never open paths supplied by the ELF."""
    if not elf.has_dwarf_info():
        return {"unavailable_reason": "ELF has no DWARF debug information"}
    dwarf = elf.get_dwarf_info()
    locations: list[JsonValue] = []
    count = 0
    seen: set[tuple[str, int]] = set()
    for unit in dwarf.iter_CUs():
        program = dwarf.line_program_for_CU(unit)
        if program is None:
            continue
        for entry in program.get_entries():
            count += 1
            if count > MAX_DWARF_ENTRIES:
                return {
                    "locations": locations,
                    "truncated": True,
                    "unavailable_reason": "DWARF scan reached its entry limit",
                }
            state = entry.state
            if state is None or state.end_sequence or not address <= state.address < address + size:
                continue
            files = program["file_entry"]
            # DWARF 5 file indexes are zero-based; older line tables are one-based.
            index = int(state.file) - (0 if program.header.version >= 5 else 1)
            if not 0 <= index < len(files) or state.line is None:
                continue
            name = files[index].name
            path = name.decode("utf-8", errors="replace") if isinstance(name, bytes) else str(name)
            key = (path, int(state.line))
            if key in seen:
                continue
            seen.add(key)
            if len(locations) >= MAX_SOURCE_LOCATIONS:
                return {"locations": locations, "truncated": True}
            locations.append(
                {"file": path, "line": int(state.line), "address": f"0x{int(state.address):x}"}
            )
    if not locations:
        return {"unavailable_reason": "no DWARF line locations cover the function"}
    return {
        "locations": locations,
        "truncated": False,
        "note": "Build-time paths are metadata, not permission to read host files.",
    }


def _direct_target(instruction: JsonObject) -> int | None:
    mnemonic, operands = instruction.get("mnemonic"), instruction.get("operands")
    if not isinstance(mnemonic, str) or not isinstance(operands, str):
        return None
    if mnemonic not in ("bl", "blx", "call", "jal"):
        return None
    match = re.fullmatch(r"(?:[a-z0-9]+,\s*)?#?(0x[0-9a-fA-F]+)", operands)
    return int(match[1], 16) if match is not None else None


def _instructions(result: JsonObject) -> list[JsonObject]:
    values = result.get("instructions")
    return (
        [value for value in values if isinstance(value, dict)] if isinstance(values, list) else []
    )


def _walk(
    root: str, edges: list[JsonObject], depth: int, *, reverse: bool = False
) -> list[JsonValue]:
    selected: list[JsonValue] = []
    frontier = {root}
    seen = {root}
    for level in range(1, depth + 1):
        following: set[str] = set()
        for edge in edges:
            start, end = edge["caller"], edge["callee"]
            if reverse:
                start, end = end, start
            if isinstance(start, str) and isinstance(end, str) and start in frontier:
                selected.append({**edge, "depth": level})
                if end not in seen:
                    following.add(end)
        seen.update(following)
        frontier = following
        if not frontier:
            break
    return selected


def hardware_accesses(elf: ELFFile, disassembly: JsonObject) -> JsonObject:
    """Identify conservative Arm absolute-address candidates, not proven MMIO effects."""
    if elf.header["e_machine"] not in ("EM_ARM", 40):
        return {"unavailable_reason": "absolute-address tracking currently supports Arm only"}
    constants: dict[str, int] = {}
    accesses: list[JsonValue] = []
    unresolved = 0
    thumb = disassembly.get("architecture") == "ARM Thumb"
    for instruction in _instructions(disassembly):
        mnemonic, operands = str(instruction["mnemonic"]), str(instruction["operands"])
        address = int(str(instruction["address"]), 16)
        if mnemonic in ("mov", "movs", "movw", "movt"):
            match = re.fullmatch(r"(r\d+),\s*#(0x[0-9a-fA-F]+|\d+)", operands)
            if match:
                register, value = match[1], int(match[2], 0)
                if mnemonic == "movt":
                    if register in constants:
                        constants[register] = (constants[register] & 0xFFFF) | (value << 16)
                else:
                    constants[register] = value
                continue
        memory = re.fullmatch(
            r"(r\d+),\s*\[(r\d+|pc)(?:,\s*#(-?(?:0x[0-9a-fA-F]+|\d+)))?\]", operands
        )
        if mnemonic.startswith(("ldr", "str")):
            if memory is None:
                unresolved += 1
                constants.clear()
                continue
            else:
                destination, base = memory[1], memory[2]
                offset = int(memory[3], 0) if memory[3] else 0
                value = ((address + 4) & ~3) if thumb else address + 8
                base_value = value if base == "pc" else constants.get(base)
                if base_value is None:
                    unresolved += 1
                else:
                    effective = base_value + offset
                    if 0x40000000 <= effective < 0x60000000 or 0xE0000000 <= effective < 0xE0100000:
                        accesses.append(
                            {
                                "instruction": instruction["address"],
                                "address": f"0x{effective:x}",
                                "operation": "read" if mnemonic.startswith("ldr") else "write",
                                "evidence": "constant register base and immediate offset",
                                "classification": "potential Arm hardware address",
                            }
                        )
                    if mnemonic == "ldr" and base == "pc":
                        for section in elf.iter_sections():
                            start, size = int(section["sh_addr"]), int(section["sh_size"])
                            if (
                                section["sh_type"] != "SHT_NOBITS"
                                and start <= effective <= start + size - 4
                            ):
                                data = section.data()[effective - start : effective - start + 4]
                                constants[destination] = int.from_bytes(
                                    data, "little" if elf.little_endian else "big"
                                )
                                break
                        else:
                            constants.pop(destination, None)
                        continue
            if mnemonic.startswith("ldr"):
                constants.pop(operands.split(",", 1)[0], None)
            continue
        # Do not propagate constants across unmodeled instructions or control flow.
        constants.clear()
    return {
        "accesses": accesses,
        "unresolved_memory_instructions": unresolved,
        "complete": False,
        "note": "Conservative candidates only: no data-flow proof, SVD match or target read. "
        "Absence of candidates does not establish absence of hardware interaction.",
    }


def investigate(
    elf: ELFFile,
    arguments: JsonObject,
    root: JsonObject,
    decode: Callable[[str, str], JsonObject],
) -> JsonObject:
    """Build a technical sheet with explicit graph and decoding limitations.

    Parameters
    ----------
    elf : ELFFile
        Verified transferred ELF artifact, without target access.
    arguments : JsonObject
        Catalogue-normalized investigation options.
    root : JsonObject
        Disassembly evidence for the selected function.
    decode : Callable[[str, str], JsonObject]
        Bounded disassembly callback for a function and symbol table.

    Returns
    -------
    JsonObject
        Technical evidence sheet, including unavailable and truncated parts.

    Raises
    ------
    ElfError
        If the root function metadata is invalid.
    """
    from .elf import ElfError

    name = str(arguments["function"])
    caller_depth, callee_depth = arguments["caller_depth"], arguments["callee_depth"]
    address, size = root["address"], root["function_size"]
    if (
        not isinstance(caller_depth, int)
        or not isinstance(callee_depth, int)
        or not isinstance(address, str)
        or not isinstance(size, int)
    ):
        raise ElfError("invalid function investigation metadata")
    functions, limited = function_symbols(elf, arguments.get("table"))
    if not any(function.name == name for function in functions):
        requested = FunctionSymbol(name, int(address, 16), size, 0, str(root["table"]))
        if len(functions) == MAX_GRAPH_FUNCTIONS:
            functions[-1] = requested
        else:
            functions.append(requested)
    edges: list[JsonObject] = []
    unavailable: list[JsonValue] = []
    unresolved: list[JsonValue] = []
    scan = (arguments["include_callers"] is True and caller_depth > 0) or callee_depth > 0
    if scan:
        for function in functions:
            try:
                result = root if function.name == name else decode(function.name, function.table)
            except ElfError as error:
                unavailable.append({"function": function.name, "reason": str(error)[:256]})
                continue
            if result.get("complete") is not True:
                limited = True
            for instruction in _instructions(result):
                target = _direct_target(instruction)
                if target is None:
                    if instruction["mnemonic"] in ("blx", "blr", "call", "jalr"):
                        unresolved.append(
                            {"function": function.name, "instruction": instruction["address"]}
                        )
                    continue
                callees = [
                    item.name
                    for item in functions
                    if item.address
                    == (target & ~1 if elf.header["e_machine"] in ("EM_ARM", 40) else target)
                ]
                if not callees:
                    unresolved.append(
                        {
                            "function": function.name,
                            "instruction": instruction["address"],
                            "target": f"0x{target:x}",
                        }
                    )
                for callee in callees:
                    if len(edges) >= MAX_GRAPH_EDGES:
                        limited = True
                        break
                    edges.append(
                        {
                            "caller": function.name,
                            "callee": callee,
                            "instruction": instruction["address"],
                        }
                    )
    dependencies: JsonObject = {
        "callers": (
            _walk(name, edges, caller_depth, reverse=True) if arguments["include_callers"] else []
        ),
        "callees": _walk(name, edges, callee_depth),
        "functions_scanned": len(functions) if scan else 0,
        "truncated": limited,
        "unavailable_functions": unavailable[:16],
        "unavailable_functions_truncated": len(unavailable) > 16,
        "unresolved_calls": unresolved[:16],
        "unresolved_calls_truncated": len(unresolved) > 16,
        "note": "Direct decoded calls only; indirect calls, inlining and tail calls "
        "may be absent. Depth limits do not guarantee whole-program completeness.",
    }
    direct_calls: list[JsonValue] = []
    backward_branches: list[JsonValue] = []
    returns: list[JsonValue] = []
    for instruction in _instructions(root):
        target = _direct_target(instruction)
        mnemonic, operands = str(instruction["mnemonic"]), str(instruction["operands"])
        if target is not None:
            direct_calls.append({"instruction": instruction["address"], "target": f"0x{target:x}"})
        branch = re.fullmatch(r"#?(0x[0-9a-fA-F]+)", operands)
        if (
            mnemonic.startswith(("b", "j"))
            and branch is not None
            and (int(branch[1], 16) <= int(str(instruction["address"]), 16))
            and target is None
        ):
            backward_branches.append({"instruction": instruction["address"], "target": branch[1]})
        if mnemonic in ("ret", "retq") or mnemonic == "bx" and operands == "lr":
            returns.append(instruction["address"])
    sheet: JsonObject = {
        "function": name,
        "analysis_mode": arguments["analysis_mode"],
        "identity": {
            key: root[key]
            for key in ("file", "table", "section", "architecture", "address", "function_size")
        },
        "role": {
            "assessment": "Semantic purpose must be established from the source evidence; "
            "the function name alone is not proof."
        },
        "dependencies": dependencies,
        "control_flow": {
            "direct_calls": direct_calls,
            "backward_branches": backward_branches,
            "return_instructions": returns,
            "note": "Decoded control-flow evidence, not a complete CFG or proof of termination.",
        },
        "findings": (
            [
                {
                    "kind": "incomplete_disassembly",
                    "description": "Not all recorded function bytes were decoded.",
                }
            ]
            if root.get("complete") is not True
            else []
        ),
        "note": "Transferred ELF evidence, not proof of running firmware identity. "
        "This sheet cannot establish absence of anomalies.",
    }
    if arguments["include_disassembly"]:
        sheet["operation"] = root
    if arguments["include_source"]:
        sheet["source_locations"] = source_locations(elf, int(address, 16), size)
    if arguments["include_hardware_access"]:
        sheet["hardware_interactions"] = hardware_accesses(elf, root)
    return sheet
