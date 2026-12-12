# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Correlated GDB analysis of one address: symbol, source, instruction and observed bytes."""

import re
from typing import Any

import gdb

from .shared.address_analysis import MAX_ADDRESS_ANALYSIS_BYTES
from .target_memory import TargetMemoryReader, TargetReadError

_INFO_SYMBOL = re.compile(
    r"(?P<name>.+?)(?: \+ (?P<offset>\d+))? in section (?P<section>\S+)(?: of (?P<objfile>.+))?"
)


def _unavailable(reason: str) -> dict[str, Any]:
    return {"available": False, "unavailable_reason": reason}


def _symbol_info(address: int) -> dict[str, Any]:
    """Resolve the nearest ELF symbol through GDB's symbol tables."""
    try:
        text = gdb.execute(f"info symbol 0x{address:x}", to_string=True).strip()
    except (gdb.error, RuntimeError) as error:
        return _unavailable(f"symbol lookup failed: {error}")
    first_line = text.splitlines()[0].strip() if text else ""
    match = _INFO_SYMBOL.fullmatch(first_line)
    if match is None:
        return _unavailable(first_line or "GDB returned no symbol information")
    offset = match.group("offset")
    return {
        "available": True,
        "unavailable_reason": None,
        "name": match.group("name"),
        "offset": int(offset) if offset is not None else 0,
        "section": match.group("section"),
        "objfile": match.group("objfile"),
    }


def _function_info(address: int) -> dict[str, Any]:
    """Resolve the enclosing debug-information function, when one covers the address."""
    try:
        block = gdb.block_for_pc(address)
        while block is not None and block.function is None:
            block = block.superblock
        if block is None or block.function is None:
            return _unavailable("no debug-information function covers the address")
        return {
            "available": True,
            "unavailable_reason": None,
            "name": block.function.print_name,
            "start": f"0x{block.start:x}",
            "end": f"0x{block.end:x}",
        }
    except (gdb.error, RuntimeError) as error:
        return _unavailable(f"block lookup failed: {error}")


def _source_info(address: int) -> dict[str, Any]:
    """Resolve the source file and line, when line debug information exists."""
    try:
        sal = gdb.find_pc_line(address)
    except (gdb.error, RuntimeError) as error:
        return _unavailable(f"line lookup failed: {error}")
    symtab = getattr(sal, "symtab", None)
    line = getattr(sal, "line", 0)
    if symtab is None or not isinstance(line, int) or line <= 0:
        return _unavailable("no source line information for the address")
    path_reason = None
    try:
        filename = symtab.fullname() or symtab.filename
    except (gdb.error, RuntimeError) as error:
        filename = symtab.filename
        path_reason = f"full source path unavailable: {error}"
    result: dict[str, Any] = {
        "available": True,
        "unavailable_reason": None,
        "file": filename,
        "line": line,
    }
    if path_reason is not None:
        result["path_unavailable_reason"] = path_reason
    return result


def _instruction_info(
    address: int, data: bytes | None, source: str, unavailable_reason: str
) -> dict[str, Any]:
    """Disassemble the captured bytes without additional target-memory reads."""
    if data is None:
        return _unavailable(unavailable_reason)
    captured = data
    try:
        import gdb.disassembler as disassembler
    except ImportError:
        return _unavailable("GDB's Python disassembler API is unavailable")
    if not all(
        hasattr(disassembler, name)
        for name in ("Disassembler", "builtin_disassemble", "register_disassembler")
    ):
        return _unavailable("GDB's Python disassembler API is incomplete")

    class CapturedBytes:
        def read_memory(self, length: int, offset: int = 0) -> memoryview:
            if offset < 0 or length < 0 or offset + length > len(captured):
                raise gdb.MemoryError("instruction exceeds the captured memory range")
            return memoryview(captured)[offset : offset + length]

    class CapturedDisassembler(disassembler.Disassembler):
        def __init__(self) -> None:
            super().__init__("address-analysis")

        def __call__(self, info: Any) -> Any:
            if info.address != address:
                raise gdb.MemoryError("instruction address is outside the captured memory range")
            # The types-gdb stub omits builtin_disassemble's memory_source argument.
            return disassembler.builtin_disassemble(info, CapturedBytes())  # type: ignore[call-arg]

    try:
        architecture = gdb.selected_inferior().architecture()
        architecture_name = architecture.name()
        previous = disassembler.register_disassembler(
            CapturedDisassembler(), architecture_name  # type: ignore[arg-type]
        )
        try:
            instructions = architecture.disassemble(address, count=1)
        finally:
            disassembler.register_disassembler(previous, architecture_name)
    except (gdb.error, RuntimeError) as error:
        return _unavailable(f"disassembly failed: {error}")
    if not instructions:
        return _unavailable("GDB returned no instruction at the address")
    instruction = instructions[0]
    length = instruction.get("length")
    if (
        instruction.get("addr") != address
        or isinstance(length, bool)
        or not isinstance(length, int)
        or not 1 <= length <= len(captured)
    ):
        return _unavailable("GDB returned an instruction outside the captured memory range")
    return {
        "available": True,
        "unavailable_reason": None,
        "address": f"0x{instruction['addr']:x}",
        "assembly": str(instruction["asm"]).strip(),
        "length": length,
        "bytes": captured[:length].hex(),
        "source": source,
    }


def _elf_info(address: int, symbol: dict[str, Any]) -> dict[str, Any]:
    """Collect ELF context: executable, objfile covering the address, and section."""
    executable: str | None = None
    objfile_name = symbol.get("objfile")
    reason: str | None = None
    try:
        progspace = gdb.current_progspace()
    except (gdb.error, RuntimeError) as error:
        progspace, reason = None, f"program space unavailable: {error}"
    if progspace is not None:
        executable = progspace.filename
        finder = getattr(progspace, "objfile_for_address", None)
        if objfile_name is None and finder is not None:
            try:
                objfile = finder(address)
            except (gdb.error, RuntimeError) as error:
                objfile = None
                reason = f"object file lookup failed: {error}"
            if objfile is not None:
                objfile_name = objfile.filename
    section = symbol.get("section")
    if reason is None and objfile_name is None and section is None:
        reason = "no loaded ELF section could be associated with the address"
    return {
        "executable": executable,
        "objfile": objfile_name,
        "section": section,
        "unavailable_reason": reason,
    }


def _observed_bytes(address: int, length: int) -> tuple[dict[str, Any], bytes | None]:
    """Read target bytes directly through the selected remote connection."""
    try:
        connection = gdb.selected_inferior().connection
        if connection is None or connection.type not in ("remote", "extended-remote"):
            return (
                {**_unavailable("no remote target connection"), "bytes": None, "length": length},
                None,
            )
        send_packet = getattr(connection, "send_packet", None)
        if send_packet is None:
            return (
                {
                    **_unavailable("GDB cannot read directly from the remote connection"),
                    "bytes": None,
                    "length": length,
                },
                None,
            )
        reply = send_packet(f"m{address:x},{length:x}")
    except (gdb.error, RuntimeError) as error:
        return (
            {
                **_unavailable(f"target memory read failed: {error}"),
                "bytes": None,
                "length": length,
            },
            None,
        )
    if (
        not isinstance(reply, bytes)
        or re.fullmatch(rb"E[0-9a-fA-F]{2}", reply) is not None
        or re.fullmatch(rb"[0-9a-fA-F]+", reply) is None
    ):
        return (
            {
                **_unavailable(f"remote memory read failed: {reply!r}"),
                "bytes": None,
                "length": length,
            },
            None,
        )
    if len(reply) != length * 2:
        return (
            {
                **_unavailable("remote memory read returned an incomplete range"),
                "bytes": None,
                "length": length,
            },
            None,
        )
    data = bytes.fromhex(reply.decode("ascii"))
    return (
        {
            "available": True,
            "unavailable_reason": None,
            "bytes": data.hex(),
            "length": len(data),
            "byte_order": "address-ascending",
            "source": "remote-target",
        },
        data,
    )


def analyze_address(address: int) -> dict[str, Any]:
    """Correlate symbol, function, source line, instruction, ELF data and target bytes.

    Every part is resolved independently through GDB, so one missing source of
    information (for example stripped debug data or unreadable target memory)
    never hides the others; each unavailable part carries an explicit reason.

    Parameters
    ----------
    address : int
        Address to analyze, within the 64-bit address domain.

    Returns
    -------
    dict[str, Any]
        Correlated ``symbol``, ``function``, ``source``, ``instruction``,
        ``elf`` and ``observed_bytes`` parts for the address. At most
        ``MAX_ADDRESS_ANALYSIS_BYTES`` target bytes are read in one remote
        request, then disassembled locally from those bytes.

    Raises
    ------
    ValueError
        If the address is not an integer within the 64-bit address domain.
    """
    if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address < 2**64:
        raise ValueError("address must be an integer within the 64-bit address domain")
    symbol = _symbol_info(address)
    length = min(MAX_ADDRESS_ANALYSIS_BYTES, 2**64 - address)
    observed, data = _observed_bytes(address, length)
    instruction_source = "remote-target"
    instruction_reason = "instruction bytes were not observed"
    if data is None:
        try:
            inferior = gdb.selected_inferior()
            if inferior.connection is None and inferior.pid == 0:
                data = TargetMemoryReader(inferior).read_bytes(address, length)
                instruction_source = "gdb-file-memory"
        except (gdb.error, TargetReadError) as error:
            instruction_reason = f"instruction bytes unavailable: {error}"
    return {
        "address": f"0x{address:x}",
        "symbol": symbol,
        "function": _function_info(address),
        "source": _source_info(address),
        "instruction": _instruction_info(address, data, instruction_source, instruction_reason),
        "elf": _elf_info(address, symbol),
        "observed_bytes": observed,
        "provenance_note": (
            "Symbol and source metadata describe GDB's loaded files; target bytes have not "
            "been compared with the ELF artifact."
        ),
    }


def analyze_address_request(address: int) -> dict[str, Any]:
    """Return the correlated address analysis or an explicit invalid-request error."""
    try:
        return analyze_address(address)
    except ValueError as error:
        return {"error": str(error)}
