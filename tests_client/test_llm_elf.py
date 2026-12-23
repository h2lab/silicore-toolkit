# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded local ELF artifact analysis offered to agent conversations."""

import asyncio
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import struct
from typing import Any
from unittest.mock import Mock

import pytest

from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.audit import ProjectContext
from silicore_dashboard.llm.contracts import ActionPlan, PlannedAction, PolicyOutcome, ToolCall
from silicore_dashboard.llm.gateway import GatewayError, ToolGateway
from silicore_dashboard.llm.policy import ProtectionPolicy
from silicore_dashboard.llm.project.elf import ElfError, ElfInspector
from silicore_dashboard.llm.tools import ToolCatalogue, ToolValidationError
from silicore_dashboard.project import LoadedProject, ProjectArtifact
from pyGdbToolkit.shared.rtos import ProjectComponent, ProjectDescription
from test_llm_contracts import _context

NOW = "2026-01-01T00:00:00+00:00"
TEXT_ADDRESS = 0x08000100
DATA_ADDRESS = 0x20000000
# movs r0, #1 ; bx lr ; one zeroed literal word patched by the relocation.
TEXT = bytes.fromhex("01207047") + b"\x00\x00\x00\x00"


def _elf_bytes(*, rela: bool = False, mpu_symbols: bool = False, calls: bool = False) -> bytes:
    """Build a minimal, valid little-endian ELF32 ARM executable.

    The image contains Thumb code, one data word, a symbol table with the
    ``main`` function and ``counter`` object, one ``R_ARM_ABS32`` relocation
    and two PT_LOAD segments with distinct physical and virtual data addresses.
    """
    data = b"\x2a\x00\x00\x00"
    symtab = b"".join(
        (
            struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0),
            struct.pack("<IIIBBH", 1, TEXT_ADDRESS | 1, 6 if calls else 4, 0x12, 0, 1),
            struct.pack("<IIIBBH", 6, DATA_ADDRESS, 4, 0x11, 0, 2),
        )
    )
    strtab = b"\x00main\x00counter\x00"
    if calls:
        symtab += struct.pack("<IIIBBH", len(strtab), (TEXT_ADDRESS + 6) | 1, 2, 0x12, 0, 1)
        strtab += b"leaf\x00"
    if mpu_symbols:
        for name in ("mpu_init", "arm_mpu_setup"):
            symtab += struct.pack("<IIIBBH", len(strtab), 0, 0, 0x10, 0, 0)
            strtab += name.encode() + b"\x00"
    relocation_name = ".rela.text" if rela else ".rel.text"
    relocation = (
        struct.pack("<IIi", TEXT_ADDRESS + 4, (2 << 8) | 2, -4)
        if rela
        else struct.pack("<II", TEXT_ADDRESS + 4, (2 << 8) | 2)
    )
    section_names = (".text", ".data", ".symtab", ".strtab", relocation_name, ".shstrtab")
    shstrtab = b"\x00" + b"\x00".join(name.encode() for name in section_names) + b"\x00"
    blobs = (
        (".text", bytes.fromhex("00f001f870477047") if calls else TEXT, 4),
        (".data", data, 4),
        (".symtab", symtab, 4),
        (".strtab", strtab, 1),
        (relocation_name, relocation, 4),
        (".shstrtab", shstrtab, 1),
    )
    layout: dict[str, tuple[int, int]] = {}
    offset = 52 + 2 * 32
    for name, blob, align in blobs:
        offset += -offset % align
        layout[name] = (offset, len(blob))
        offset += len(blob)
    offset += -offset % 4
    shoff = offset
    header = struct.pack(
        "<4sBBBBB7xHHIIIIIHHHHHH",
        b"\x7fELF",
        1,  # ELF32
        1,  # little-endian
        1,  # current version
        0,
        0,
        2,  # ET_EXEC
        40,  # EM_ARM
        1,
        TEXT_ADDRESS | 1,
        52,
        shoff,
        0x05000000,  # EABI v5
        52,
        32,
        2,
        40,
        7,
        6,
    )
    phdrs = struct.pack(
        "<IIIIIIII", 1, layout[".text"][0], TEXT_ADDRESS, TEXT_ADDRESS, 8, 8, 5, 4
    ) + struct.pack(
        "<IIIIIIII", 1, layout[".data"][0], DATA_ADDRESS, TEXT_ADDRESS + 8, 4, 8, 6, 4
    )
    names: dict[str, int] = {}
    name_offset = 1
    for name in section_names:
        names[name] = name_offset
        name_offset += len(name) + 1

    def shdr(
        name: str,
        kind: int,
        flags: int,
        addr: int,
        link: int = 0,
        info: int = 0,
        align: int = 1,
        entsize: int = 0,
    ) -> bytes:
        start, size = layout[name]
        return struct.pack(
            "<IIIIIIIIII", names[name], kind, flags, addr, start, size, link, info, align, entsize
        )

    shdrs = b"".join(
        (
            struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            shdr(".text", 1, 0x6, TEXT_ADDRESS, align=4),
            shdr(".data", 1, 0x3, DATA_ADDRESS, align=4),
            shdr(".symtab", 2, 0, 0, link=4, info=1, align=4, entsize=16),
            shdr(".strtab", 3, 0, 0),
            shdr(
                relocation_name,
                4 if rela else 9,
                0,
                0,
                link=3,
                info=1,
                align=4,
                entsize=12 if rela else 8,
            ),
            shdr(".shstrtab", 3, 0, 0),
        )
    )
    image = bytearray(header + phdrs)
    for name, blob, _ in blobs:
        start, _ = layout[name]
        image.extend(b"\x00" * (start - len(image)))
        image.extend(blob)
    image.extend(b"\x00" * (shoff - len(image)))
    image.extend(shdrs)
    return bytes(image)


def _project(
    root: Path, files: dict[str, bytes] | None = None, declared: tuple[str, ...] | None = None
) -> ProjectContext:
    """Write executables under ``root`` and describe them as a loaded Zephyr project."""
    files = {"zephyr/zephyr.elf": _elf_bytes()} if files is None else files
    artifacts = [ProjectArtifact("zephyr.yml", 4, hashlib.sha256(b"app\n").hexdigest())]
    for path, content in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(content)
        artifacts.append(ProjectArtifact(path, len(content), hashlib.sha256(content).hexdigest()))
    component = ProjectComponent(
        "app", "application", executables=tuple(files) if declared is None else declared
    )
    loaded = LoadedProject(
        "zephyr",
        root,
        "/srv/stage/demo",
        tuple(artifacts),
        ProjectDescription("demo", "v1", (component,)),
        {"loaded": True},
    )
    return ProjectContext.from_loaded(loaded, NOW)


def _call(inspector: ElfInspector, name: str, **arguments: Any) -> dict[str, Any]:
    call = ToolCatalogue().prepare(ToolCall("id", name, arguments))
    return inspector.execute(name, json.loads(call.params_json))


def test_elf_inspect_reports_verified_header_information(tmp_path: Path) -> None:
    inspector = ElfInspector(_project(tmp_path))
    result = _call(inspector, "elf_inspect")
    assert result["file"] == "zephyr/zephyr.elf"
    assert result["sha256"] == hashlib.sha256(_elf_bytes()).hexdigest()
    assert result["class"] == "ELF32"
    assert result["byte_order"] == "little"
    assert result["type"] == "ET_EXEC"
    assert result["machine"] == "EM_ARM"
    assert result["architecture"] == "ARM"
    assert result["entry_point"] == "0x8000101"
    assert result["section_count"] == 7
    assert result["segment_count"] == 2
    assert result["executables"] == ["zephyr/zephyr.elf"]
    assert "not evidence" in result["note"]


def test_elf_selection_is_used_when_file_is_omitted(tmp_path: Path) -> None:
    files = {
        "kernel/kernel.elf": _elf_bytes(),
        "app/app.elf": _elf_bytes(),
    }
    inspector = ElfInspector(_project(tmp_path, files))

    assert inspector.executables == ("app/app.elf", "kernel/kernel.elf")
    assert inspector.selected is None
    assert inspector.select("kernel/kernel.elf") == "kernel/kernel.elf"

    result = _call(inspector, "elf_inspect")
    assert result["file"] == "kernel/kernel.elf"


def test_manual_elf_commands_use_selected_project_executable(tmp_path: Path) -> None:
    project = _project(tmp_path, {"app.elf": _elf_bytes(), "kernel.elf": _elf_bytes()})
    app = SilicoreDashboardApp("ws://127.0.0.1:1")
    app._audit._project = project
    app._append_output = Mock()
    app._append_rendered_output = Mock()
    app._finish_manual = Mock()

    async def exercise() -> None:
        await app.execute_command("elf list")
        await app.execute_command("elf select kernel.elf")
        for command in (
            "elf inspect",
            "elf sections --offset 1 --limit 1",
            "elf symbols --table .symtab --limit 2",
            "elf symbol-lookup main",
            "elf address-lookup 0x08000100",
            "elf relocations --section .rel.text",
            "elf memory-map --limit 1",
            "elf function-disassemble main --max-bytes 4",
            "elf investigate-function main --caller-depth 0 --callee-depth 0",
        ):
            await app.execute_command(command)
            output = app._append_rendered_output.call_args.args[0]
            result = json.loads(output[0])
            file = result.get("file") or result["identity"]["file"]
            assert file == "kernel.elf", command
            assert app._finish_manual.call_args.args[1] == "ok", command
            if command.startswith("elf sections"):
                assert result["offset"] == 1
                assert [section["name"] for section in result["sections"]] == [".text"]
            if command.startswith("elf function-disassemble"):
                assert result["instructions"][0]["mnemonic"] == "movs"
        assert result["source"]["unavailable_reason"]

        await app.execute_command("elf sections --limit 101")
        assert app._finish_manual.call_args.args[1] == "error"
        assert "limit" in app._append_output.call_args.args[0]
        await app.execute_command("elf select missing.elf")
        assert app._selected_elf == "kernel.elf"
        await app.execute_command("elf address-lookup invalid")
        assert app._finish_manual.call_args.args[1] == "error"
        await app.execute_command("elf symbols --offset nope")
        assert app._finish_manual.call_args.args[1] == "error"
        (tmp_path / "kernel.elf").write_bytes(b"changed")
        await app.execute_command("elf inspect")
        assert app._finish_manual.call_args.args[1] == "error"

    asyncio.run(exercise())


def test_manual_elf_requires_selection_for_multiple_executables(tmp_path: Path) -> None:
    project = _project(tmp_path, {"app.elf": _elf_bytes(), "kernel.elf": _elf_bytes()})
    app = SilicoreDashboardApp("ws://127.0.0.1:1")
    app._append_output = Mock()
    app._append_rendered_output = Mock()
    app._finish_manual = Mock()

    async def exercise() -> None:
        await app.execute_command("elf inspect")
        assert "load an RTOS project" in app._append_output.call_args.args[0]
        app._audit._project = project
        await app.execute_command("elf inspect")
        assert app._finish_manual.call_args.args[1] == "error"
        assert "several executables" in app._append_output.call_args.args[0]
        app._append_rendered_output.assert_not_called()

    asyncio.run(exercise())


def test_elf_sections_reports_flags_and_paginates(tmp_path: Path) -> None:
    inspector = ElfInspector(_project(tmp_path))
    result = _call(inspector, "elf_sections", offset=1, limit=1)
    assert result["total"] == 7
    assert result["offset"] == 1
    assert result["has_more"] is True
    assert result["sections"] == [
        {
            "index": 1,
            "name": ".text",
            "type": "SHT_PROGBITS",
            "address": "0x8000100",
            "offset": "0x74",
            "size": "0x8",
            "flags": ["SHF_ALLOC", "SHF_EXECINSTR"],
            "flags_raw": "0x6",
            "unknown_flags": "0x0",
            "alignment": 4,
            "entry_size": 0,
            "link": 0,
            "info": 0,
        }
    ]
    final_page = _call(inspector, "elf_sections", offset=7)
    assert final_page["sections"] == []
    assert final_page["has_more"] is False
    assert final_page["total"] == 7
    with pytest.raises(ToolValidationError, match="invalid argument limit"):
        ToolCatalogue().prepare(ToolCall("sections", "elf_sections", {"limit": 101}))


def test_elf_symbols_reads_tables_and_paginates(tmp_path: Path) -> None:
    inspector = ElfInspector(_project(tmp_path))
    result = _call(inspector, "elf_symbols", offset=1, limit=1)
    assert result["total"] == 3
    assert result["tables"] == [
        {"name": ".symtab", "section_index": 3, "symbol_count": 3}
    ]
    assert result["has_more"] is True
    assert result["symbols"] == [
        {
            "table": ".symtab",
            "table_section_index": 3,
            "index": 1,
            "name": "main",
            "value": "0x8000101",
            "size": 4,
            "type": "STT_FUNC",
            "binding": "STB_GLOBAL",
            "visibility": "STV_DEFAULT",
            "section": ".text",
        }
    ]
    selected = _call(inspector, "elf_symbols", table=".symtab", offset=2, limit=1)
    assert selected["symbols"][0]["name"] == "counter"
    assert selected["symbols"][0]["section"] == ".data"
    assert _call(inspector, "elf_symbols", offset=3)["symbols"] == []
    with pytest.raises(ElfError, match="unknown symbol table .dynsym"):
        _call(inspector, "elf_symbols", table=".dynsym")


def test_elf_symbol_lookup_returns_substring_matches_and_empty_results(tmp_path: Path) -> None:
    inspector = ElfInspector(
        _project(tmp_path, {"zephyr/zephyr.elf": _elf_bytes(mpu_symbols=True)})
    )
    result = _call(inspector, "elf_symbol_lookup", symbol="main")
    assert result["total"] == 1
    assert result["symbol"] == "main"
    assert result["matches"] == [
        {
            "table": ".symtab",
            "table_section_index": 3,
            "name": "main",
            "value": "0x8000101",
            "size": 4,
            "type": "STT_FUNC",
            "binding": "STB_GLOBAL",
            "visibility": "STV_DEFAULT",
            "section": ".text",
        }
    ]
    partial = _call(inspector, "elf_symbol_lookup", symbol="mpu", limit=1)
    assert partial["total"] == 2
    assert [entry["name"] for entry in partial["matches"]] == ["mpu_init"]
    assert partial["has_more"] is True
    next_page = _call(inspector, "elf_symbol_lookup", symbol="mpu", offset=1, limit=1)
    assert [entry["name"] for entry in next_page["matches"]] == ["arm_mpu_setup"]
    assert _call(inspector, "elf_symbol_lookup", symbol="MPU")["matches"] == []
    assert _call(inspector, "elf_symbol_lookup", symbol="missing")["matches"] == []
    with pytest.raises(ElfError, match="unknown symbol table .dynsym"):
        _call(inspector, "elf_symbol_lookup", symbol="main", table=".dynsym")


def test_elf_function_disassemble_is_bounded_and_resumable(tmp_path: Path) -> None:
    inspector = ElfInspector(_project(tmp_path))
    first = _call(inspector, "elf_function_disassemble", function="main", max_bytes=2)
    assert first["architecture"] == "ARM Thumb"
    assert first["address"] == "0x8000100"
    assert first["function_size"] == 4
    assert first["instructions"][0]["mnemonic"] == "movs"
    assert first["decoded_bytes"] == 2
    assert first["complete"] is False
    assert first["has_more"] is True
    assert first["next_offset"] == 2
    second = _call(
        inspector, "elf_function_disassemble", function="main", offset=first["next_offset"]
    )
    assert second["instructions"][0]["mnemonic"] == "bx"
    assert second["instructions"][0]["address"] == "0x8000102"
    assert second["byte_offset"] == 2
    assert second["complete"] is True
    assert second["has_more"] is False
    with pytest.raises(ElfError, match="no defined function named missing"):
        _call(inspector, "elf_function_disassemble", function="missing")


def test_elf_address_lookup_maps_sections_and_nearest_symbols(tmp_path: Path) -> None:
    inspector = ElfInspector(_project(tmp_path))
    result = _call(inspector, "elf_address_lookup", address="0x08000102")
    assert result["address"] == "0x8000102"
    assert result["mapped_sections"][0]["name"] == ".text"
    assert result["total"] == 1
    symbol = result["symbols"][0]
    assert symbol["name"] == "main"
    assert symbol["match"] == "nearest_preceding"
    assert symbol["offset_from_symbol"] == 2
    assert symbol["covers_address"] is True
    exact = _call(inspector, "elf_address_lookup", address="0x08000100")
    assert exact["symbols"][0]["match"] == "exact"
    data = _call(inspector, "elf_address_lookup", address="0x20000002")
    assert data["mapped_sections"][0]["name"] == ".data"
    assert data["symbols"][0]["name"] == "counter"
    assert data["symbols"][0]["covers_address"] is True
    unmapped = _call(inspector, "elf_address_lookup", address="0xdeadbeef")
    assert unmapped["mapped_sections"] == []
    assert unmapped["symbols"] == []
    assert unmapped["total"] == 0


def test_elf_relocations_reports_linked_symbol_and_implicit_addend(tmp_path: Path) -> None:
    inspector = ElfInspector(_project(tmp_path))
    result = _call(inspector, "elf_relocations", offset=0, limit=1)
    assert result["total"] == 1
    assert result["relocation_sections"] == [
        {
            "name": ".rel.text",
            "section_index": 5,
            "format": "REL",
            "target_section": {"index": 1, "name": ".text"},
            "symbol_table": {"name": ".symtab", "section_index": 3},
            "relocation_count": 1,
        }
    ]
    assert result["relocations"] == [
        {
            "relocation_section": ".rel.text",
            "relocation_section_index": 5,
            "target_section": {"index": 1, "name": ".text"},
            "format": "REL",
            "offset": "0x8000104",
            "type": "R_ARM_ABS32",
            "type_id": 2,
            "symbol_index": 2,
            "symbol": {
                "table": ".symtab",
                "table_section_index": 3,
                "index": 2,
                "name": "counter",
                "value": "0x20000000",
                "size": 4,
                "type": "STT_OBJECT",
                "binding": "STB_GLOBAL",
                "visibility": "STV_DEFAULT",
                "section": ".data",
            },
            "addend": None,
            "addend_kind": "implicit",
        }
    ]
    assert _call(inspector, "elf_relocations", offset=1)["relocations"] == []
    selected = _call(inspector, "elf_relocations", relocation_section=".rel.text")
    assert selected["total"] == 1
    with pytest.raises(ElfError, match="unknown relocation section .rela.text"):
        _call(inspector, "elf_relocations", relocation_section=".rela.text")


def test_elf_relocations_preserves_signed_rela_addend(tmp_path: Path) -> None:
    inspector = ElfInspector(_project(tmp_path, {"zephyr/zephyr.elf": _elf_bytes(rela=True)}))
    result = _call(inspector, "elf_relocations", relocation_section=".rela.text")
    assert result["relocations"][0]["format"] == "RELA"
    assert result["relocations"][0]["addend"] == -4
    assert result["relocations"][0]["addend_kind"] == "explicit"


def test_elf_memory_map_maps_file_virtual_and_physical_ranges(tmp_path: Path) -> None:
    inspector = ElfInspector(_project(tmp_path))
    result = _call(inspector, "elf_memory_map", limit=1)
    assert result["total"] == 2
    assert result["has_more"] is True
    text_segment = result["segments"][0]
    assert text_segment["index"] == 0
    assert text_segment["type"] == "PT_LOAD"
    assert text_segment["loadable"] is True
    assert text_segment["flags"] == ["PF_R", "PF_X"]
    assert text_segment["file_offset"] == "0x74"
    assert text_segment["file_size"] == "0x8"
    assert text_segment["virtual_address"] == "0x8000100"
    assert text_segment["physical_address"] == "0x8000100"
    assert text_segment["memory_size"] == "0x8"
    assert text_segment["zero_fill_size"] == "0x0"
    assert text_segment["sections"] == [
        {
            "index": 1,
            "name": ".text",
            "type": "SHT_PROGBITS",
            "file_offset": "0x0",
            "virtual_offset": "0x0",
            "size": "0x8",
            "mapping": "file_backed",
        }
    ]
    data_page = _call(inspector, "elf_memory_map", offset=1)
    data_segment = data_page["segments"][0]
    assert data_segment["virtual_address"] == "0x20000000"
    assert data_segment["physical_address"] == "0x8000108"
    assert data_segment["file_size"] == "0x4"
    assert data_segment["memory_size"] == "0x8"
    assert data_segment["zero_fill_size"] == "0x4"
    assert data_segment["sections"][0]["name"] == ".data"
    assert data_segment["sections"][0]["file_offset"] == "0x0"
    assert data_segment["sections"][0]["virtual_offset"] == "0x0"
    assert data_page["has_more"] is False


def test_elf_tools_are_advertised_only_with_elf_access() -> None:
    catalogue = ToolCatalogue()
    normal = {definition.name for definition in catalogue.definitions(include_project=True)}
    with_elf = {
        definition.name
        for definition in catalogue.definitions(include_project=True, include_elf=True)
    }
    assert "elf_inspect" not in normal
    assert "elf_sections" not in normal
    assert "elf_symbols" not in normal
    assert "elf_symbol_lookup" not in normal
    assert "elf_function_disassemble" not in normal
    assert "elf_address_lookup" not in normal
    assert "elf_relocations" not in normal
    assert "elf_memory_map" not in normal
    assert "elf_inspect" in with_elf
    assert "elf_sections" in with_elf
    assert "elf_symbols" in with_elf
    assert "elf_symbol_lookup" in with_elf
    assert "elf_function_disassemble" in with_elf
    assert "elf_address_lookup" in with_elf
    assert "elf_relocations" in with_elf
    assert "elf_memory_map" in with_elf


def test_file_selection_requires_one_transferred_executable(tmp_path: Path) -> None:
    image = _elf_bytes()
    project = _project(tmp_path, {"a/one.elf": image, "b/two.elf": image})
    inspector = ElfInspector(project)
    assert inspector.executables == ("a/one.elf", "b/two.elf")
    with pytest.raises(ElfError, match="a/one.elf, b/two.elf"):
        _call(inspector, "elf_inspect")
    with pytest.raises(ElfError, match="transferred executables"):
        _call(inspector, "elf_inspect", file="zephyr.yml")
    assert _call(inspector, "elf_inspect", file="b/two.elf")["file"] == "b/two.elf"
    with pytest.raises(ElfError, match="declares no transferred executable"):
        ElfInspector(_project(tmp_path, {"a/one.elf": image}, declared=("missing.elf",)))


def test_artifact_integrity_failures_are_explicit(tmp_path: Path) -> None:
    project = _project(tmp_path)
    inspector = ElfInspector(project)
    _call(inspector, "elf_inspect")
    (tmp_path / "zephyr/zephyr.elf").write_bytes(_elf_bytes() + b"\x00")
    with pytest.raises(ElfError, match="changed since the project was loaded"):
        _call(inspector, "elf_sections")
    (tmp_path / "zephyr/zephyr.elf").unlink()
    with pytest.raises(ElfError, match="cannot read ELF artifact"):
        _call(ElfInspector(project), "elf_inspect")
    not_elf = b"plain text, not an ELF image"
    broken = _project(tmp_path, {"zephyr/zephyr.elf": not_elf})
    with pytest.raises(ElfError, match="not a readable ELF file"):
        _call(ElfInspector(broken), "elf_inspect")


def test_policy_allows_elf_analysis_and_honors_denials(tmp_path: Path) -> None:
    context = _context()
    call = ToolCall("inspect", "elf_inspect", {})
    plan = ActionPlan("p", context.context_id, "Inspect ELF", (PlannedAction(call, "Inspect"),))
    decision = ProtectionPolicy().evaluate(plan, context)
    assert decision.outcome is PolicyOutcome.ALLOW
    assert any("ELF artifact" in reason for reason in decision.reasons)
    denied = ProtectionPolicy(denied_tools=("elf_inspect",)).evaluate(plan, context)
    assert denied.outcome is PolicyOutcome.DENY


def test_gateway_executes_elf_analysis_locally(tmp_path: Path) -> None:
    inspector = ElfInspector(_project(tmp_path))

    class Requester:
        def __init__(self) -> None:
            self.methods: list[str] = []

        async def request(self, method: str, params: Any = None, timeout: float = 60) -> Any:
            self.methods.append(method)
            assert method == "target.context"
            return json.loads(json.dumps(asdict(_context())))

    async def run() -> None:
        context = _context()
        inspect = ToolCall("inspect", "elf_inspect", {})
        sections = ToolCall("sections", "elf_sections", {"offset": 1, "limit": 1})
        symbols = ToolCall("symbols", "elf_symbols", {"offset": 1, "limit": 1})
        lookup = ToolCall("lookup", "elf_symbol_lookup", {"symbol": "main"})
        disassemble = ToolCall(
            "disassemble", "elf_function_disassemble", {"function": "main"}
        )
        address = ToolCall("address", "elf_address_lookup", {"address": "0x8000102"})
        relocations = ToolCall("relocations", "elf_relocations", {})
        memory_map = ToolCall("memory_map", "elf_memory_map", {"limit": 1})
        plan = ActionPlan(
            "p",
            context.context_id,
            "Inspect",
            (
                PlannedAction(inspect, "Inspect ELF"),
                PlannedAction(sections, "Read ELF sections"),
                PlannedAction(symbols, "Read ELF symbols"),
                PlannedAction(lookup, "Look up a symbol"),
                PlannedAction(disassemble, "Disassemble a function"),
                PlannedAction(address, "Map an ELF address"),
                PlannedAction(relocations, "Read ELF relocations"),
                PlannedAction(memory_map, "Read ELF memory map"),
            ),
        )
        current = True
        requester = Requester()
        gateway = ToolGateway(
            requester, ProtectionPolicy(), elf=inspector, elf_current=lambda: current
        )
        (
            inspect_result,
            sections_result,
            symbols_result,
            lookup_result,
            disassembly_result,
            address_result,
            relocation_result,
            memory_map_result,
        ) = await gateway.execute(plan, context)
        assert not inspect_result.is_error and not sections_result.is_error
        assert not symbols_result.is_error and not lookup_result.is_error
        assert not disassembly_result.is_error
        assert not address_result.is_error
        assert not relocation_result.is_error
        assert not memory_map_result.is_error
        assert json.loads(inspect_result.content)["result"]["machine"] == "EM_ARM"
        assert json.loads(sections_result.content)["result"]["sections"][0]["name"] == ".text"
        assert json.loads(symbols_result.content)["result"]["symbols"][0]["name"] == "main"
        assert json.loads(lookup_result.content)["result"]["matches"][0]["name"] == "main"
        assert (
            json.loads(disassembly_result.content)["result"]["instructions"][0]["mnemonic"]
            == "movs"
        )
        assert json.loads(address_result.content)["result"]["symbols"][0]["name"] == "main"
        assert (
            json.loads(relocation_result.content)["result"]["relocations"][0]["type"]
            == "R_ARM_ABS32"
        )
        assert (
            json.loads(memory_map_result.content)["result"]["segments"][0]["type"] == "PT_LOAD"
        )
        assert all(method == "target.context" for method in requester.methods)
        current = False
        with pytest.raises(GatewayError, match="loaded project changed"):
            await gateway.execute(plan, context)
        unavailable = ToolGateway(requester, ProtectionPolicy())
        with pytest.raises(GatewayError, match="ELF analysis is unavailable"):
            await unavailable.execute(plan, context)

    asyncio.run(run())
