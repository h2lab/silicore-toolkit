# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Optional static-analysis provider and Ghidra CLI tests."""

import asyncio
import base64
from contextlib import nullcontext
import hashlib
import importlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

from elftools.elf.elffile import ELFFile
import pytest

from silicore_analysis import import_provider_result
from silicore_analysis.elf import correlate_elf_address
import silicore_dashboard.analysis.ghidra as ghidra_module
from silicore_dashboard.analysis import AnalysisError, save_analysis_result
from silicore_dashboard.analysis.angr import AngrProvider
from silicore_dashboard.analysis.ghidra import GhidraProvider
from silicore_dashboard.analysis.indirect import save_indirect_result
from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.cli import _parser, analysis_provider
from silicore_dashboard.firmware import (
    FirmwareImage,
    FirmwareWorkspace,
    decode_dump_candidates,
    firmware_input_digest,
)
from silicore_dashboard.llm.contracts import JsonObject
from silicore_dashboard.llm.controller import AgentSettings
from silicore_dashboard.product_audit import _identity, _tools
from silicore_audit import store as product_store
from silicore_dashboard.llm.knowledge import KnowledgeClient
from silicore_dashboard.llm.orchestrator import AgentBudget, RunOutcome
from silicore_dashboard.llm.registry import default_registry
from silicore_dashboard.llm.scripted import ScriptedProvider
from silicore_dashboard.llm.store import ContextStore, EntryKind
from test_audit import _loaded, _select_product
from test_llm_agent_cli import _context

_LANGUAGE_ID = "ARM:LE:32:v7"


@pytest.fixture
def pyghidra_api(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    class FakeJavaException(Exception):
        pass

    api = SimpleNamespace(
        started=Mock(return_value=True),
        start=Mock(),
        modules={},
    )
    real_import_module = importlib.import_module

    def fake_import_module(name: str) -> object:
        if name == "pyghidra":
            return api
        if name == "jpype":
            return SimpleNamespace(
                JException=FakeJavaException, JArray=lambda _: bytearray, JByte=int
            )
        if name in api.modules:
            return api.modules[name]
        return real_import_module(name)

    monkeypatch.setattr(ghidra_module, "version", lambda _: "3.2.0")
    monkeypatch.setattr(
        ghidra_module, "importlib", SimpleNamespace(import_module=fake_import_module)
    )
    return api


def _ghidra_home(root: Path, version: str = "12.0") -> Path:
    root.mkdir()
    (root / "Ghidra").mkdir()
    (root / "Ghidra" / "application.properties").write_text(
        f"application.version={version}\n", encoding="utf-8"
    )
    return root


def _analysis_result(image: FirmwareImage, input_digest: str) -> JsonObject:
    return {
        "schema_version": 1,
        "provider": "ghidra",
        "input": {"image_id": image.image_id, "sha256": input_digest},
        "program": {
            "name": "firmware",
            "format": "Raw Binary",
            "language_id": _LANGUAGE_ID,
            "compiler_spec_id": "default",
            "endianness": "little",
            "image_base": 0x08001000,
        },
        "functions": [],
    }


class _Iterator:
    def __init__(self, values: list[object]) -> None:
        self._values = iter(values)
        self._next: object | None = None
        self._advance()

    def _advance(self) -> None:
        self._next = next(self._values, None)

    def hasNext(self) -> bool:
        return self._next is not None

    def next(self) -> object:
        value = self._next
        if value is None:
            raise StopIteration
        self._advance()
        return value


def _function(name: str, address: int) -> Mock:
    function = Mock()
    entry_point = Mock()
    entry_point.getOffset.return_value = address
    function.getEntryPoint.return_value = entry_point
    function.getName.return_value = name
    return function


def _set_program_context(api: SimpleNamespace, program: Mock) -> Mock:
    project = Mock()
    api.open_project = Mock(return_value=project)
    api.program_context = Mock(side_effect=lambda *_: nullcontext(program))
    _set_loaded_block(program, 0x08001000, 4)
    return project


def _set_loaded_block(program: Mock, start: int, size: int) -> None:
    block = program.getMemory.return_value.getBlock.return_value
    block.getStart.return_value.getOffset.return_value = start
    block.getSize.return_value = size

    def read_memory(address: object, data: bytearray) -> int:
        data[:] = b"\x00\xbf\x00\xbf"[: len(data)]
        return len(data)

    program.getMemory.return_value.getBytes.side_effect = read_memory


def _raw_image(workspace: FirmwareWorkspace, tmp_path: Path) -> FirmwareImage:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"\x00\xbf\x00\xbf")
    return workspace.import_image(source, 0x08001000)


def test_product_attaches_only_verified_analysis(tmp_path: Path) -> None:
    """Retain both provider and image identities and reject a mismatched snapshot."""
    root = tmp_path / "images"
    image = _raw_image(FirmwareWorkspace(root), tmp_path)
    digest = firmware_input_digest(image)
    result = save_analysis_result(image, "ghidra", _analysis_result(image, digest))
    app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=root)
    app._append_output = Mock()
    report = tmp_path / "product.json"
    db = tmp_path / "product" / "project.sqlite"

    async def run() -> None:
        await _select_product(app, db, create=True)
        await app._execute_firmware_command("firmware list")
        await app._execute_audit_command("audit product attach firmware 1 app")
        command = "audit product attach analysis 1 app ghidra"
        await app._execute_audit_command(command)
        await app._execute_audit_command(f'audit product report "{report}"')
        records = json.loads(report.read_text())["history"]
        artifacts = records[1]["action"]["artifacts"]
        assert records[0]["action"]["artifacts"][0]["reference"] == image.image_id
        assert [a["sha256"] for a in artifacts] == [
            digest,
            hashlib.sha256(result.read_bytes()).hexdigest(),
        ]
        result.write_text(json.dumps(_analysis_result(image, "00" * 32)))
        with pytest.raises(AnalysisError, match="digest"):
            await app._execute_audit_command(command)

    asyncio.run(run())


def test_product_instruction_evidence_reopens_with_svd_and_finding(tmp_path: Path) -> None:
    """Keep verified instruction and SVD provenance available after reopening the journal."""
    root = tmp_path / "images"
    image = _raw_image(FirmwareWorkspace(root), tmp_path)
    digest = firmware_input_digest(image)
    result = _analysis_result(image, digest)
    result["functions"] = [
        {
            "start": 0x08001000,
            "end": 0x08001004,
            "name": "read_gpio",
            "instructions": [
                {"address": 0x08001000, "bytes": "6800", "mnemonic": "ldr", "operands": ["r0"]}
            ],
            "memory_references": [
                {"source": 0x08001000, "target": 0x40000014, "kind": "READ"},
                {"source": 0x08001000, "target": 0x40000030, "kind": "READ"},
            ],
            "calls": [],
            "basic_blocks": [],
        }
    ]
    analysis_path = save_analysis_result(image, "ghidra", result)
    svd = tmp_path / "board.svd"
    svd.write_text("""<device><name>ExampleDevice</name><addressUnitBits>8</addressUnitBits>
        <peripherals><peripheral><name>GPIOA</name><baseAddress>0x40000000</baseAddress>
        <registers><register><name>ODR</name><addressOffset>0x14</addressOffset>
        <size>32</size></register></registers></peripheral></peripherals></device>""")
    db = tmp_path / "product" / "project.sqlite"
    report = tmp_path / "report.json"
    app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=root)
    app._append_output = Mock()

    async def run() -> None:
        execute = app._execute_audit_command
        await _select_product(app, db, create=True)
        await app._execute_firmware_command("firmware list")
        command = "audit product attach instruction 1 app ghidra"
        with pytest.raises(ValueError, match="instruction"):
            await execute(f"{command} 0x8001000 0x8001002")
        await execute(f'{command} 0x8001000 0x8001000 "{svd}"')
        await execute(
            "audit product note analysis 1 reviewer probable medium high "
            '"Review required" "Unknown" "Static only" "Inspect source"'
        )
        await _select_product(app, db)
        await execute("audit product observation 2")
        observation = json.loads(app._append_output.call_args.args[0])
        evidence = observation["evidence"]["action"]
        assert evidence["location"]["function_name"] == "read_gpio"
        assert evidence["location"]["instruction_address"] == 0x08001000
        assert evidence["location"]["registers"][0]["register"] == "ODR"
        assert "0x40000030" in evidence["location"]["unmatched"][0]
        assert (
            evidence["artifacts"][1]["sha256"]
            == hashlib.sha256(analysis_path.read_bytes()).hexdigest()
        )
        assert evidence["artifacts"][2]["sha256"] == hashlib.sha256(svd.read_bytes()).hexdigest()
        shared = _tools(product_store.load(db))(
            "audit_evidence", {"requirement": "analysis", "offset": 0}
        )
        assert shared["items"][0]["location"]["registers"][0]["register"] == "ODR"
        await execute(f'audit product report "{report}"')
        assert json.loads(report.read_text())["security_findings"][0]["evidence_id"] == 1

    asyncio.run(run())


@pytest.mark.parametrize("version", [4, 5])
def test_product_correlates_instruction_with_dwarf_and_authorized_source(
    tmp_path: Path, version: int
) -> None:
    """Keep actual DWARF interval matches and source identity across replay."""
    if shutil.which("gcc") is None:
        pytest.skip("gcc is required")
    source = tmp_path / "example.c"
    source.write_text("int answer(int n) { return n + 3; }\nint main(void) { return answer(1); }\n")
    binary = tmp_path / "example.elf"
    subprocess.run(
        ["gcc", f"-gdwarf-{version}", "-O0", "-no-pie", str(source), "-o", str(binary)],
        check=True,
    )
    with binary.open("rb") as stream:
        symbol = ELFFile(stream).get_section_by_name(".symtab").get_symbol_by_name("answer")[0]
        start, size = symbol["st_value"], symbol["st_size"]
    address = start + 1
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = workspace.import_image(binary)
    result = _analysis_result(image, firmware_input_digest(image))
    result["functions"] = [
        {
            "start": start,
            "end": start + size,
            "name": "answer",
            "instructions": [
                {"address": address, "bytes": "90", "mnemonic": "nop", "operands": []}
            ],
            "memory_references": [{"source": address, "target": 0x40000014, "kind": "READ"}],
            "calls": [],
            "basic_blocks": [],
        }
    ]
    save_analysis_result(image, "ghidra", result)
    app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
    app._append_output = Mock()
    app._audit.set_project(_loaded(tmp_path))
    db = tmp_path / "product" / "project.sqlite"
    original_digest = hashlib.sha256(source.read_bytes()).hexdigest()
    (tmp_path / "links").mkdir()
    (tmp_path / "links" / "example.c").symlink_to(source)
    svd = tmp_path / "board.svd"
    svd.write_text("""<device><name>ExampleDevice</name><addressUnitBits>8</addressUnitBits>
        <peripherals><peripheral><name>GPIOA</name><baseAddress>0x40000000</baseAddress>
        <registers><register><name>ODR</name><addressOffset>0x14</addressOffset>
        <size>32</size></register></registers></peripheral></peripherals></device>""")

    async def run() -> None:
        await _select_product(app, db, create=True)
        await app._execute_firmware_command("firmware list")
        command = f"audit product attach correlate 1 app ghidra {start:#x} {address:#x}"
        with pytest.raises(ValueError):
            await app._execute_audit_command(f"{command} --source ../example.c")
        with pytest.raises(ValueError):
            await app._execute_audit_command(f"{command} --source links/example.c")
        await app._execute_audit_command(f'{command} --source example.c --svd "{svd}"')
        source.write_text("changed source; correspondence with the ELF is not proven\n")
        await app._execute_audit_command(f'{command} --source example.c --svd "{svd}"')
        await _select_product(app, db)
        project = product_store.load(db)
        evidence = project.report()["history"][0]["action"]
        assert "answer" in evidence["elf"]["symbols"]
        assert evidence["elf"]["locations"][0]["file"] == "example.c"
        assert evidence["elf"]["locations"][0]["line"] == 1
        assert evidence["location"]["registers"][0]["register"] == "ODR"
        assert evidence["artifacts"][-1]["sha256"] == original_digest
        assert (
            project.report()["history"][1]["action"]["artifacts"][-1]["sha256"]
            == hashlib.sha256(source.read_bytes()).hexdigest()
        )
        shared = _tools(project)("audit_evidence", {"requirement": "analysis", "offset": 0})
        assert shared["items"][0]["elf"]["locations"][0]["line"] == 1

    asyncio.run(run())


def _minimal_elf() -> bytes:
    entry = 0x08001001
    header = (
        b"\x7fELF"
        + bytes((1, 1, 1, 0, 0))
        + b"\x00" * 7
        + struct.pack(
            "<HHIIIIIHHHHHH",
            2,
            40,
            1,
            entry,
            52,
            0,
            0,
            52,
            32,
            1,
            0,
            0,
            0,
        )
    )
    segment = struct.pack("<8I", 1, 84, 0x08001000, 0x08001000, 4, 8, 5, 4)
    return header + segment + b"CODE"


def test_elf_correlation_explicitly_reports_missing_dwarf(tmp_path: Path) -> None:
    """An ELF without debug data cannot establish a source location."""
    path = tmp_path / "stripped.elf"
    path.write_bytes(_minimal_elf())
    with path.open("rb") as stream:
        result = correlate_elf_address(ELFFile(stream), 0x08001000)
    assert not result.locations
    assert any("no embedded DWARF" in reason for reason in result.limitations)


@pytest.mark.parametrize("verdict", ["confirmed", "partial", "divergent", "unverifiable"])
def test_product_identity_requires_matching_untruncated_recorded_result(
    tmp_path: Path, verdict: str
) -> None:
    """Keep the original verdict and coverage, rejecting ambiguous or unrelated results."""
    binary = tmp_path / "image.elf"
    binary.write_bytes(_minimal_elf())
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = workspace.import_image(binary)
    measurement = {
        "verdict": verdict,
        "verdict_reasons": ["test"],
        "executables_truncated": False,
        "target_read": {"available": True, "unavailable_reason": None},
        "executables": [
            {"sha256": firmware_input_digest(image), "regions": [], "regions_truncated": False}
        ],
        "compared_bytes": 4,
        "total_loadable_bytes": 4,
    }
    data = {
        "call_id": "id",
        "content": json.dumps({"result": measurement, "truncated": False}),
        "is_error": False,
    }
    call = {
        "session_id": "session",
        "context_id": "context",
        "data": {"call_id": "id", "name": "firmware_identity_check", "arguments": {}},
    }
    reply = {"session_id": "session", "context_id": "context", "data": data}
    dossier = (
        {"id": "dossier"},
        [
            {"sequence": 1, "kind": "llm_tool_call", "payload": call},
            {
                "sequence": 2,
                "kind": "llm_tool_result",
                "payload": reply,
                "created_at": "2026-01-01",
            },
        ],
    )
    evidence = _identity(image.image_id, "app", 2, workspace, dossier)
    assert f'"verdict": "{verdict}"' in evidence.limitation
    data["content"] = json.dumps({"truncated": True})
    with pytest.raises(ValueError, match="truncated"):
        _identity(image.image_id, "app", 2, workspace, dossier)
    data["content"] = json.dumps({"result": {**measurement, "executables": []}, "truncated": False})
    with pytest.raises(ValueError, match="match"):
        _identity(image.image_id, "app", 2, workspace, dossier)
    data["content"] = "[REDACTED:test]"
    with pytest.raises(ValueError, match="redacted"):
        _identity(image.image_id, "app", 2, workspace, dossier)


def test_product_identity_attachment_from_real_session_journal(tmp_path: Path) -> None:
    """A session result is attached without making a target RPC."""
    binary = tmp_path / "image.elf"
    binary.write_bytes(_minimal_elf())
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = workspace.import_image(binary)
    app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
    app._append_output = Mock()
    app.client.request = AsyncMock()
    journal = ContextStore(tmp_path / "session.sqlite")
    app._audit_journal = journal
    journal.start_audit("test", {})
    journal.create_session("session", "test", _context())
    journal.append(
        "session",
        EntryKind.TOOL_CALL,
        {"call_id": "id", "name": "firmware_identity_check", "arguments": {}},
    )
    measurement = {
        "verdict": "partial",
        "verdict_reasons": ["test"],
        "executables_truncated": False,
        "target_read": {"available": True, "unavailable_reason": None},
        "executables": [
            {"sha256": firmware_input_digest(image), "regions": [], "regions_truncated": False}
        ],
        "compared_bytes": 2,
        "total_loadable_bytes": 4,
    }
    journal.append(
        "session",
        EntryKind.TOOL_RESULT,
        {
            "call_id": "id",
            "is_error": False,
            "content": json.dumps({"result": measurement, "truncated": False}),
        },
    )
    _, events = journal.read_audit()
    sequence = next(e["sequence"] for e in events if e["kind"] == "llm_tool_result")
    db = tmp_path / "product" / "project.sqlite"

    async def run() -> None:
        await _select_product(app, db, create=True)
        await app._execute_firmware_command("firmware list")
        await app._execute_audit_command(f"audit product attach identity 1 app {sequence}")
        await _select_product(app, db)

    try:
        asyncio.run(run())
        evidence = product_store.load(db).records[0].action
        assert '"verdict": "partial"' in evidence.limitation
        assert '"compared_bytes": 2' in evidence.limitation
        app.client.request.assert_not_awaited()
    finally:
        journal.close()


def test_ghidra_provider_runs_headless_with_explicit_raw_binary_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pyghidra_api: SimpleNamespace
) -> None:
    home = _ghidra_home(tmp_path / "ghidra")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    provider = GhidraProvider(home, _LANGUAGE_ID)
    captured: list[tuple[object, ...]] = []

    def analyze(
        project_path: Path,
        import_path: Path,
        image_id: str,
        input_digest: str,
        language_id: str | None,
        load_address: int | None,
        extra_segments: tuple[object, ...],
        reset_entry: int | None,
    ) -> JsonObject:
        captured.append(
            (
                project_path,
                import_path.name,
                import_path.read_bytes(),
                image_id,
                input_digest,
                language_id,
                load_address,
                extra_segments,
            )
        )
        return _analysis_result(image, input_digest)

    monkeypatch.setattr(provider, "_analyze_program", analyze)

    result = provider.analyze(image)

    assert result["provider"] == "ghidra"
    assert result["input"]["image_id"] == image.image_id
    expected = hashlib.sha256(b"silicore-firmware-segments-v1\0")
    expected.update((0x08001000).to_bytes(8, "big"))
    expected.update((4).to_bytes(8, "big"))
    expected.update(hashlib.sha256(b"\x00\xbf\x00\xbf").digest())
    assert result["input"]["sha256"] == expected.hexdigest() == firmware_input_digest(image)
    assert result["program"]["language_id"] == _LANGUAGE_ID
    assert result["functions"] == []
    assert captured[0][1:3] == ("segment-0000.bin", b"\x00\xbf\x00\xbf")
    assert captured[0][5:] == (_LANGUAGE_ID, 0x08001000, ())
    assert captured[0][0] == image.directory / "analysis" / "ghidra" / captured[0][4]
    assert pyghidra_api.started.call_count == 1


def test_ghidra_provider_uses_elf_metadata_without_raw_binary_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pyghidra_api: SimpleNamespace
) -> None:
    home = _ghidra_home(tmp_path / "ghidra")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    source = tmp_path / "firmware.elf"
    source.write_bytes(_minimal_elf())
    image = workspace.import_image(source)
    provider = GhidraProvider(home)
    captured: list[tuple[str | None, int | None, str]] = []

    def analyze(
        project_path: Path,
        import_path: Path,
        image_id: str,
        input_digest: str,
        language_id: str | None,
        load_address: int | None,
        extra_segments: tuple[object, ...],
        reset_entry: int | None,
    ) -> JsonObject:
        captured.append((language_id, load_address, import_path.suffix))
        return _analysis_result(image, input_digest)

    monkeypatch.setattr(provider, "_analyze_program", analyze)

    result = provider.analyze(image)

    assert result["input"]["image_id"] == image.image_id
    assert result["input"]["sha256"] == hashlib.sha256(_minimal_elf()).hexdigest()
    assert result["input"]["sha256"] == firmware_input_digest(image)
    assert captured == [(None, None, ".elf")]
    assert pyghidra_api.started.call_count == 1


def test_ghidra_provider_stages_noncontiguous_segments_without_filling_gaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pyghidra_api: SimpleNamespace
) -> None:
    home = _ghidra_home(tmp_path / "ghidra")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    first_segment = image.manifest["regions"][0]["segments"][0]
    first_segment["size"] = 4
    image.manifest["regions"][0]["end"] = 0x0800100C
    second_bytes = b"\x01\x02\x03\x04"
    second_path = image.directory / "segments" / "second.bin"
    second_path.parent.mkdir()
    second_path.write_bytes(second_bytes)
    image.manifest["artifacts"].append(
        {
            "path": "segments/second.bin",
            "format": "bin",
            "size": len(second_bytes),
            "sha256": hashlib.sha256(second_bytes).hexdigest(),
        }
    )
    image.manifest["regions"][0]["segments"].append(
        {
            "start": 0x08001008,
            "size": len(second_bytes),
            "path": "segments/second.bin",
            "sha256": hashlib.sha256(second_bytes).hexdigest(),
        }
    )
    image.manifest_path.write_text(json.dumps(image.manifest), encoding="utf-8")
    image = workspace.list_images()[0]
    provider = GhidraProvider(home, _LANGUAGE_ID)
    captured: list[tuple[int, bytes]] = []

    def analyze(
        project_path: Path,
        import_path: Path,
        image_id: str,
        input_digest: str,
        language_id: str | None,
        load_address: int | None,
        extra_segments: tuple[object, ...],
        reset_entry: int | None,
    ) -> JsonObject:
        captured.append((load_address or 0, import_path.read_bytes()))
        captured.extend(
            (getattr(segment, "start"), getattr(segment, "path").read_bytes())
            for segment in extra_segments
        )
        return _analysis_result(image, input_digest)

    monkeypatch.setattr(provider, "_analyze_program", analyze)

    result = provider.analyze(image)

    assert result["input"]["image_id"] == image.image_id
    expected = hashlib.sha256(b"silicore-firmware-segments-v1\0")
    for start, data in ((0x08001000, b"\x00\xbf\x00\xbf"), (0x08001008, second_bytes)):
        expected.update(start.to_bytes(8, "big"))
        expected.update(len(data).to_bytes(8, "big"))
        expected.update(hashlib.sha256(data).digest())
    assert result["input"]["sha256"] == expected.hexdigest() == firmware_input_digest(image)
    assert captured == [(0x08001000, b"\x00\xbf\x00\xbf"), (0x08001008, second_bytes)]
    assert pyghidra_api.started.call_count == 1

    manifest = json.loads(image.manifest_path.read_text())
    segments = manifest["regions"][0]["segments"]
    segments.reverse()
    image.manifest_path.write_text(json.dumps(manifest))
    assert firmware_input_digest(image) == expected.hexdigest()
    segments[0]["start"] = 0x08001002
    image.manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="overlapping"):
        firmware_input_digest(image)


@pytest.mark.parametrize(
    "failure", ["wrong-image", "wrong-provider", "wrong-digest", "wrong-base", "incomplete"]
)
def test_provider_result_must_match_image_before_publication(tmp_path: Path, failure: str) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    result = _analysis_result(image, firmware_input_digest(image))
    result_path = save_analysis_result(image, "ghidra", result)
    original = result_path.read_bytes()
    if failure == "wrong-image":
        result["input"]["image_id"] = "another-image"
    elif failure == "wrong-provider":
        result["provider"] = "other"
    elif failure == "wrong-digest":
        result["input"]["sha256"] = "a" * 64
    elif failure == "wrong-base":
        result["program"]["image_base"] = 0
    else:
        del result["program"]["language_id"]

    with pytest.raises(AnalysisError):
        save_analysis_result(image, "ghidra", result)
    assert result_path.read_bytes() == original


def test_provider_result_revalidates_current_manifest_before_publication(tmp_path: Path) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    result = _analysis_result(image, firmware_input_digest(image))
    manifest = json.loads(image.manifest_path.read_text())
    region = manifest["regions"][0]
    region["start"] += 4
    region["end"] += 4
    region["segments"][0]["start"] += 4
    image.manifest_path.write_text(json.dumps(manifest))

    with pytest.raises(AnalysisError, match="digest does not match"):
        save_analysis_result(image, "ghidra", result)
    assert not (image.directory / "analysis" / "ghidra-v1.json").exists()


def test_provider_result_rejects_tampered_firmware_before_publication(tmp_path: Path) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    result = _analysis_result(image, firmware_input_digest(image))
    artifact = image.directory / image.manifest["artifacts"][0]["path"]
    artifact.write_bytes(b"EDIT")

    with pytest.raises(AnalysisError, match="artifact digest"):
        save_analysis_result(image, "ghidra", result)
    assert not (image.directory / "analysis" / "ghidra-v1.json").exists()


def test_ghidra_provider_requires_language_metadata_for_raw_bins(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    home = _ghidra_home(tmp_path / "ghidra")
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)

    with pytest.raises(AnalysisError, match="requires a Ghidra language ID"):
        GhidraProvider(home).analyze(image)


def test_ghidra_uses_capstone_cortex_m_hypothesis_with_limitations(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    source = tmp_path / "cortex.bin"
    source.write_bytes(
        struct.pack("<II", 0x20002000, 0x08001009) + bytes.fromhex("0120002800d002217047") * 16
    )
    image = FirmwareWorkspace(tmp_path / "workspace").import_image(source, 0x08001000)
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"))
    provider._analyze_program = Mock(
        return_value=_analysis_result(image, firmware_input_digest(image))
    )

    result = provider.analyze(image)

    assert provider._analyze_program.call_args.args[4] == "ARM:LE:32:Cortex"
    assert provider._analyze_program.call_args.args[7] == 0x08001008
    assert any("Capstone/vector heuristic" in item for item in result["limitations"])
    assert any("may not match the processor variant" in item for item in result["limitations"])


@pytest.mark.parametrize(
    "architecture,variant,expected",
    [
        ("arm", "Armv7E-M", "ARM:LE:32:Cortex"),
        ("armv7-m", None, "ARM:LE:32:Cortex"),
        ("armv8-m.main", "Armv8-M Mainline", "ARM:LE:32:v8-m"),
        ("arm", "Armv8.1-M Mainline", "ARM:LE:32:v8-m"),
        ("aarch64", None, "AARCH64:LE:64:v8A"),
        ("riscv:rv32", None, "RISCV:LE:32:default"),
        ("riscv:rv64", None, "RISCV:LE:64:default"),
    ],
)
def test_ghidra_selects_language_from_recorded_target_metadata(
    tmp_path: Path,
    pyghidra_api: SimpleNamespace,
    architecture: str,
    variant: str | None,
    expected: str,
) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    image.manifest["target"] = {
        "architecture": architecture,
        "architecture_variant": {
            "value": variant,
            "source": "architecture-probe",
            "unavailable_reason": None if variant else "no probe",
        },
        "gdb_byte_order": {"value": "little", "source": "gdb", "unavailable_reason": None},
    }
    image.manifest_path.write_text(json.dumps(image.manifest), encoding="utf-8")
    image = FirmwareWorkspace(tmp_path / "workspace").list_images()[0]

    assert GhidraProvider(_ghidra_home(tmp_path / "ghidra"))._language_for_image(image) == expected


@pytest.mark.parametrize(
    "target",
    [
        {"architecture": "arm", "gdb_byte_order": {"value": "little"}},
        {"architecture": "armv7-m", "gdb_byte_order": {"value": "big"}},
        {"architecture": "armv7-m"},
        {"architecture": "riscv", "gdb_byte_order": {"value": "little"}},
    ],
)
def test_ghidra_does_not_guess_ambiguous_language(
    tmp_path: Path, pyghidra_api: SimpleNamespace, target: dict[str, object]
) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    image.manifest["target"] = target

    with pytest.raises(AnalysisError, match="insufficient for automatic selection"):
        GhidraProvider(_ghidra_home(tmp_path / "ghidra"))._language_for_image(image)


@pytest.mark.parametrize("variant", ["Armv7E-M", "Armv8-M Mainline"])
def test_ghidra_rejects_conflicting_gdb_and_probe_variants(
    tmp_path: Path, pyghidra_api: SimpleNamespace, variant: str
) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    image.manifest["target"] = {
        "architecture": "armv7-m",
        "architecture_variant": {"value": variant},
        "gdb_byte_order": {"value": "little"},
    }
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"))
    with pytest.raises(AnalysisError, match="conflicts with probe variant"):
        provider._language_for_image(image)


def test_ghidra_explicit_language_takes_precedence_over_inference(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    image.manifest["target"] = {
        "architecture": "armv7-m",
        "gdb_byte_order": {"value": "little"},
        "ghidra_language_id": "ARM:LE:32:v8-m",
    }
    home = _ghidra_home(tmp_path / "ghidra")
    assert GhidraProvider(home)._language_for_image(image) == "ARM:LE:32:v8-m"
    assert GhidraProvider(home, _LANGUAGE_ID)._language_for_image(image) == _LANGUAGE_ID
    image.manifest["target"]["ghidra_language_id"] = "invalid"
    with pytest.raises(AnalysisError, match="invalid target.ghidra_language_id"):
        GhidraProvider(home)._language_for_image(image)


def test_ghidra_rejects_reuse_of_project_with_different_language(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"))
    project = Mock()
    pyghidra_api.open_project = Mock(return_value=project)
    program = Mock()
    program.getLanguage.return_value.getLanguageID.return_value = "ARM:LE:32:v7"
    pyghidra_api.program_context = Mock(return_value=nullcontext(program))

    with pytest.raises(AnalysisError, match="existing Ghidra project uses"):
        provider._analyze_program(
            tmp_path / "project",
            tmp_path / "firmware.bin",
            "id",
            "a" * 64,
            "ARM:LE:32:Cortex",
            0x08000000,
            (),
        )
    program.save.assert_not_called()
    project.close.assert_called_once()


def test_dump_metadata_drives_offline_ghidra_analysis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pyghidra_api: SimpleNamespace
) -> None:
    response = {
        "schema_version": 1,
        "context_token": "a" * 64,
        "target": {
            "architecture": "arm",
            "architecture_variant": {
                "value": "Armv7E-M",
                "source": "architecture-probe",
                "unavailable_reason": None,
            },
            "gdb_byte_order": {
                "value": "little",
                "source": "gdb",
                "unavailable_reason": None,
            },
        },
        "regions": [
            {
                "index": 0,
                "start": 0x08001000,
                "end": 0x08001004,
                "kind": "flash",
                "source": "gdb-server",
                "qualified": True,
                "qualification": "readable endpoints",
            }
        ],
    }
    token, target, candidates = decode_dump_candidates(response)
    rpc = Mock()
    rpc.request = AsyncMock(
        return_value={
            "schema_version": 1,
            "status": "readable",
            "address": 0x08001000,
            "size": 4,
            "content": base64.b64encode(b"\x00\xbf\x00\xbf").decode("ascii"),
        }
    )
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    asyncio.run(workspace.dump_region(rpc, token, candidates[0], target))
    image = workspace.list_images()[0]
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"))
    captured: list[tuple[str | None, int | None]] = []

    def analyze(
        project_path: Path,
        import_path: Path,
        image_id: str,
        input_digest: str,
        language_id: str | None,
        load_address: int | None,
        extra_segments: tuple[object, ...],
        reset_entry: int | None,
    ) -> JsonObject:
        captured.append((language_id, load_address))
        result = _analysis_result(image, input_digest)
        program = result["program"]
        assert isinstance(program, dict)
        program["language_id"] = language_id
        return result

    monkeypatch.setattr(provider, "_analyze_program", analyze)
    result = provider.analyze(image)
    assert captured == [("ARM:LE:32:Cortex", 0x08001000)]
    assert result["program"]["language_id"] == "ARM:LE:32:Cortex"


def test_ghidra_provider_persists_project_and_uses_raw_binary_base_address(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pyghidra_api: SimpleNamespace,
) -> None:
    home = _ghidra_home(tmp_path / "ghidra")
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    provider = GhidraProvider(home, _LANGUAGE_ID)
    project = Mock()
    project.getProjectData.return_value.getFile.return_value = None
    pyghidra_api.open_project = Mock(return_value=project)
    builder = Mock()
    for method in ("project", "source", "name", "loaders", "language", "addLoaderArg"):
        getattr(builder, method).return_value = builder
    load_results = Mock()
    builder.load.return_value = load_results
    pyghidra_api.program_loader = Mock(return_value=builder)
    program = Mock()
    _set_loaded_block(program, 0x08001000, 4)
    pyghidra_api.program_context = Mock(side_effect=lambda *_: nullcontext(program))
    pyghidra_api.task_monitor = Mock(return_value=object())
    pyghidra_api.modules["ghidra.program.util"] = SimpleNamespace(
        GhidraProgramUtilities=SimpleNamespace(shouldAskToAnalyze=Mock(return_value=False))
    )
    monkeypatch.setattr(
        provider,
        "_export_program",
        lambda _api, _program, _image_id, digest, _base: _analysis_result(image, digest),
    )
    import_path = tmp_path / "firmware.bin"
    import_path.write_bytes(b"\x00\xbf\x00\xbf")

    provider._analyze_program(
        tmp_path / "project",
        import_path,
        image.image_id,
        "a" * 64,
        _LANGUAGE_ID,
        0x08001000,
        (),
    )

    builder.loaders.assert_called_once_with("BinaryLoader")
    builder.addLoaderArg.assert_called_once_with("-loader-baseAddr", "0x8001000")
    load_results.save.assert_called_once_with(pyghidra_api.task_monitor.return_value)
    load_results.close.assert_called_once()
    program.save.assert_called_once()
    project.save.assert_called_once()
    project.close.assert_called_once()


def test_ghidra_rejects_project_loaded_at_wrong_address(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"), _LANGUAGE_ID)
    program = Mock()
    project = _set_program_context(pyghidra_api, program)
    program.getMemory.return_value.getBlock.return_value = None

    with pytest.raises(AnalysisError, match="expected load address"):
        provider.list_functions(image)
    project.close.assert_called_once()


def test_ghidra_rejects_project_with_modified_binary_contents(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"), _LANGUAGE_ID)
    program = Mock()
    project = _set_program_context(pyghidra_api, program)

    def read_modified(address: object, data: bytearray) -> int:
        data[:] = b"\x00\xbf\x01\xbf"
        return len(data)

    program.getMemory.return_value.getBytes.side_effect = read_modified
    with pytest.raises(AnalysisError, match="project bytes differ"):
        provider.list_functions(image)
    project.close.assert_called_once()


def test_ghidra_rejects_changed_firmware_before_project_interaction(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"), _LANGUAGE_ID)
    artifact = image.directory / image.manifest["artifacts"][0]["path"]
    artifact.write_bytes(b"\x00\xbf\x01\xbf")
    pyghidra_api.open_project = Mock()

    with pytest.raises(AnalysisError, match="cannot verify firmware analysis input"):
        provider.list_functions(image)
    pyghidra_api.open_project.assert_not_called()


def test_ghidra_indirect_analysis_rejects_extra_initialized_memory(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"), _LANGUAGE_ID)
    program = Mock()
    _set_program_context(pyghidra_api, program)
    block = Mock()
    block.isInitialized.return_value = True
    block.getStart.return_value.getAddressSpace.return_value = (
        program.getAddressFactory.return_value.getDefaultAddressSpace.return_value
    )
    block.getStart.return_value.getOffset.return_value = 0x09000000
    block.getSize.return_value = 4
    program.getMemory.return_value.getBlocks.return_value = [block]
    with pytest.raises(AnalysisError, match="outside the verified firmware segments"):
        provider.resolve_indirect(image)


def test_ghidra_indirect_analysis_rechecks_project_bytes_after_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pyghidra_api: SimpleNamespace
) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"), _LANGUAGE_ID)
    program = Mock()
    _set_program_context(pyghidra_api, program)
    program.getMemory.return_value.getBlocks.return_value = []
    program.getLanguage.return_value.isBigEndian.return_value = False
    decompiler = Mock()
    decompiler.openProgram.return_value = True
    pyghidra_api.modules["ghidra.app.decompiler"] = SimpleNamespace(
        DecompInterface=lambda: decompiler
    )
    pyghidra_api.modules["ghidra.program.model.pcode"] = SimpleNamespace()
    pyghidra_api.task_monitor = Mock()

    def scan() -> JsonObject:
        def read_modified(address: object, data: bytearray) -> int:
            data[:] = b"\x00\xbf\x01\xbf"
            return len(data)

        program.getMemory.return_value.getBytes.side_effect = read_modified
        return {}

    monkeypatch.setattr(ghidra_module, "GhidraDataflow", lambda *_: SimpleNamespace(scan=scan))
    with pytest.raises(AnalysisError, match="project bytes differ"):
        provider.resolve_indirect(image)
    decompiler.dispose.assert_called_once()


def test_ghidra_rejects_modified_extra_segment(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    artifact = image.manifest["artifacts"][0]
    path = image.directory / artifact["path"]
    path.write_bytes(b"\x00\xbf\x00\xbf" * 2)
    artifact["size"] = 8
    artifact["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    region = image.manifest["regions"][0]
    region["end"] = 0x08001104
    second_segment = dict(region["segments"][0], start=0x08001100, file_offset=4)
    region["segments"].append(second_segment)
    image.manifest_path.write_text(json.dumps(image.manifest), encoding="utf-8")
    image = workspace.list_images()[0]
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"), _LANGUAGE_ID)
    program = Mock()
    _set_program_context(pyghidra_api, program)
    blocks = {}
    for start in (0x08001000, 0x08001100):
        block = Mock()
        block.getStart.return_value.getOffset.return_value = start
        block.getSize.return_value = 4
        blocks[start] = block
    space = program.getAddressFactory.return_value.getDefaultAddressSpace.return_value
    space.getAddress.side_effect = lambda value: int(value, 16)
    memory = program.getMemory.return_value
    memory.getBlock.side_effect = blocks.get

    def read_memory(address: int, data: bytearray) -> int:
        data[:] = b"\x00\xbf\x00\xbf" if address == 0x08001000 else b"\x00\xbf\x01\xbf"
        return len(data)

    memory.getBytes.side_effect = read_memory
    with pytest.raises(AnalysisError, match="project bytes differ"):
        provider.list_functions(image)


def test_ghidra_rejects_bytes_modified_during_analysis(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"), _LANGUAGE_ID)
    program = Mock()
    _set_program_context(pyghidra_api, program)
    program.getLanguage.return_value.getLanguageID.return_value = _LANGUAGE_ID
    pyghidra_api.task_monitor = Mock(return_value=object())
    pyghidra_api.modules["ghidra.program.util"] = SimpleNamespace(
        GhidraProgramUtilities=SimpleNamespace(shouldAskToAnalyze=Mock(return_value=True))
    )

    def modify_program(*args: object) -> None:
        def read_modified(address: object, data: bytearray) -> int:
            data[:] = b"\x00\xbf\x01\xbf"
            return len(data)

        program.getMemory.return_value.getBytes.side_effect = read_modified

    pyghidra_api.analyze = Mock(side_effect=modify_program)
    with pytest.raises(AnalysisError, match="project bytes differ"):
        provider._analyze_program(
            tmp_path / "project",
            image.directory / image.manifest["artifacts"][0]["path"],
            image.image_id,
            firmware_input_digest(image),
            _LANGUAGE_ID,
            0x08001000,
            (),
        )
    program.save.assert_not_called()


def test_ghidra_verifies_exact_segment_range_and_digest(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"), _LANGUAGE_ID)
    segment = tmp_path / "segment.bin"
    segment.write_bytes(b"prefix\x00\xbf\x00\xbfsuffix")
    program = Mock()
    _set_loaded_block(program, 0x08001000, 4)
    provider._validate_loaded_bytes(
        program, segment, 0x08001000, 4, 6, hashlib.sha256(b"\x00\xbf\x00\xbf").hexdigest()
    )
    with pytest.raises(AnalysisError, match="segment digest"):
        provider._validate_loaded_bytes(program, segment, 0x08001000, 4, 6, "0" * 64)
    program.getMemory.return_value.getBytes.return_value = 3
    program.getMemory.return_value.getBytes.side_effect = None
    with pytest.raises(AnalysisError, match="project bytes differ"):
        provider._validate_loaded_bytes(program, segment, 0x08001000, 4, 6)


def test_ghidra_opens_hidden_workspace_through_temporary_alias(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"))
    project_path = tmp_path / ".workspace" / "project"
    project_path.mkdir(parents=True)
    project = Mock()
    opened: list[Path] = []

    def open_project(path: str, name: str, create: bool = False) -> Mock:
        alias = Path(path)
        assert alias.is_symlink() and alias.resolve() == project_path
        assert name == "silicore" and create
        opened.append(alias)
        return project

    pyghidra_api.open_project = open_project
    with provider._project_context(project_path, create=True) as actual:
        assert actual is project
    project.close.assert_called_once()
    assert len(opened) == 1 and not opened[0].exists()


@pytest.mark.parametrize(
    "case",
    [
        "valid",
        "import",
        "non-cortex",
        "big-endian",
        "wrong-language",
        "partial",
        "short",
        "bad-vector",
        "bad-stack",
        "outside",
        "conflicting-variant",
    ],
)
def test_ghidra_recognizes_only_plausible_cortex_m_dump_vectors(tmp_path: Path, case: str) -> None:
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)
    image.manifest["origin"] = {"kind": "target-dump"}
    image.manifest["target"] = {
        "architecture": "armv8-m.main",
        "gdb_byte_order": {"value": "little"},
    }
    image.manifest["regions"][0]["kind"] = "flash"
    address = 0x08001000
    header = struct.pack("<II", 0x20001000, address + 0x11)
    language = "ARM:LE:32:v8-m"
    if case == "import":
        image.manifest["origin"] = {"kind": "import"}
    elif case == "non-cortex":
        image.manifest["target"]["architecture"] = "aarch64"
    elif case == "big-endian":
        image.manifest["target"]["gdb_byte_order"]["value"] = "big"
    elif case == "wrong-language":
        language = "ARM:LE:32:v7"
    elif case == "partial":
        image.manifest["regions"][0]["start"] = address - 4
    elif case == "conflicting-variant":
        image.manifest["target"]["architecture_variant"] = {"value": "Armv7-M"}
    elif case == "bad-vector":
        header = struct.pack("<II", 0x20001000, address + 0x10)
    elif case == "bad-stack":
        header = struct.pack("<II", 0x20001001, address + 0x11)
    elif case == "outside":
        header = struct.pack("<II", 0x20001000, address + 0x101)
    staged = tmp_path / "staged.bin"
    staged.write_bytes(header + bytes(24))

    segment = ghidra_module._StagedSegment(staged, address, 4 if case == "short" else 32)
    entry = GhidraProvider._cortex_m_reset_entry(image, language, (segment,))

    assert entry == (address + 0x10 if case == "valid" else None)


@pytest.mark.parametrize("failure", ["overlap", "disassemble", "create"])
def test_ghidra_reset_seed_reports_failures(pyghidra_api: SimpleNamespace, failure: str) -> None:
    program = Mock()
    manager = program.getFunctionManager.return_value
    manager.getFunctionAt.return_value = None
    manager.getFunctionContaining.return_value = Mock() if failure == "overlap" else None
    program.getListing.return_value.getInstructionAt.return_value = None
    flat = Mock()
    flat.disassemble.return_value = failure != "disassemble"
    flat.createFunction.return_value = None if failure == "create" else Mock()
    pyghidra_api.transaction = Mock(return_value=nullcontext())
    pyghidra_api.modules["ghidra.program.flatapi"] = SimpleNamespace(
        FlatProgramAPI=Mock(return_value=flat)
    )

    with pytest.raises(AnalysisError, match=failure if failure == "overlap" else "cannot"):
        GhidraProvider._seed_reset_entry(pyghidra_api, program, 0x08001040)
    flat.addEntryPoint.assert_not_called()


@pytest.mark.parametrize("background", [False, True])
def test_ghidra_detaches_jvm_starting_worker(
    tmp_path: Path, pyghidra_api: SimpleNamespace, background: bool
) -> None:
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"))
    pyghidra_api.started.return_value = False
    thread = SimpleNamespace(detach=Mock())
    provider._jpype.java = SimpleNamespace(lang=SimpleNamespace(Thread=thread))

    if background:
        asyncio.run(asyncio.to_thread(provider._start_runtime))
    else:
        provider._start_runtime()

    pyghidra_api.start.assert_called_once_with(install_dir=provider.ghidra_home)
    assert thread.detach.call_count == int(background)


@pytest.mark.skipif(
    not os.environ.get("SILICORE_TEST_GHIDRA_HOME"),
    reason="requires an explicitly configured real Ghidra installation",
)
def test_real_ghidra_imports_and_reopens_raw_image(tmp_path: Path) -> None:
    workspace = FirmwareWorkspace(tmp_path / ".workspace" / "firmware")
    image = _raw_image(workspace, tmp_path)
    image.manifest["target"] = {
        "architecture": "armv8-m.main",
        "architecture_variant": {"value": "Armv8-M Mainline"},
        "gdb_byte_order": {"value": "little"},
    }
    image.manifest_path.write_text(json.dumps(image.manifest), encoding="utf-8")
    image = workspace.list_images()[0]
    provider = GhidraProvider(Path(os.environ["SILICORE_TEST_GHIDRA_HOME"]))

    result = provider.analyze(image)
    assert result["program"]["language_id"] == "ARM:LE:32:v8-m"
    assert result["program"]["image_base"] == 0x08001000
    save_analysis_result(image, provider.provider_id, result)
    provider.list_functions(image)

    with provider._program_context(image) as program:
        address = program.getAddressFactory().getDefaultAddressSpace().getAddress("0x8001000")
        java_bytes = importlib.import_module("jpype").JArray(
            importlib.import_module("jpype").JByte
        )(4)
        assert program.getMemory().getBytes(address, java_bytes) == 4
        assert bytes(value & 0xFF for value in java_bytes) == b"\x00\xbf\x00\xbf"
        with provider._pyghidra.transaction(program, "Modify firmware for test"):
            program.getMemory().setByte(address, 1)
        program.save("Test changed bytes", provider._pyghidra.task_monitor())

    with pytest.raises(AnalysisError, match="project bytes differ"):
        provider.list_functions(image)
    with pytest.raises(AnalysisError, match="project bytes differ"):
        provider.analyze(image)


@pytest.mark.skipif(
    not os.environ.get("SILICORE_TEST_GHIDRA_HOME"),
    reason="requires an explicitly configured real Ghidra installation",
)
def test_real_ghidra_resolves_snapshot_indirect_access(tmp_path: Path) -> None:
    base = 0x08001000
    data = bytearray(0x64)
    data[:8] = struct.pack("<II", 0x20001000, base + 0x41)
    data[0x40:0x4C] = bytes.fromhex("0248006801210160704700bf")
    data[0x4C:0x50] = struct.pack("<I", base + 0x60)
    data[0x60:0x64] = struct.pack("<I", 0x40000000)
    source = tmp_path / "firmware.bin"
    source.write_bytes(data)
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = workspace.import_image(source, base)
    image.manifest["origin"] = {"kind": "target-dump"}
    image.manifest["regions"][0]["kind"] = "flash"
    image.manifest["target"] = {
        "architecture": "armv8-m.main",
        "gdb_byte_order": {"value": "little"},
    }
    image.manifest_path.write_text(json.dumps(image.manifest), encoding="utf-8")
    image = workspace.list_images()[0]
    provider = GhidraProvider(Path(os.environ["SILICORE_TEST_GHIDRA_HOME"]))
    result = provider.analyze(image)
    save_analysis_result(image, provider.provider_id, result)

    scan = provider.resolve_indirect(image)

    assert scan["truncation_reason"] is None
    matches = [
        item
        for item in scan["references"]
        if item["address"] == 0x40000000 and item["operation"] == "write"
    ]
    assert len(matches) == 1
    assert matches[0]["instruction_address"] == base + 0x46
    assert {read["address"] for read in matches[0]["snapshot_reads"]} == {
        base + 0x4C,
        base + 0x60,
    }


@pytest.mark.skipif(
    not os.environ.get("SILICORE_TEST_GHIDRA_HOME"),
    reason="requires an explicitly configured real Ghidra installation",
)
def test_real_ghidra_discovers_reset_handler_on_existing_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    address = 0x08001000
    entry = address + 0x40
    source = tmp_path / "firmware.bin"
    source.write_bytes(struct.pack("<II", 0x20001000, entry | 1) + bytes(56) + b"\x70\x47")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = workspace.import_image(source, address)
    image.manifest["origin"] = {"kind": "target-dump"}
    image.manifest["target"] = {
        "architecture": "armv8-m.main",
        "gdb_byte_order": {"value": "little"},
    }
    image.manifest["regions"][0]["kind"] = "flash"
    image.manifest_path.write_text(json.dumps(image.manifest), encoding="utf-8")
    image = workspace.list_images()[0]
    provider = GhidraProvider(Path(os.environ["SILICORE_TEST_GHIDRA_HOME"]))

    with monkeypatch.context() as patch:
        patch.setattr(provider, "_cortex_m_reset_entry", lambda *_: None)
        previous = provider.analyze(image)
    assert entry not in {function["start"] for function in previous["functions"]}

    result = provider.analyze(image)
    assert entry in {function["start"] for function in result["functions"]}
    reopened = provider.analyze(image)
    assert entry in {function["start"] for function in reopened["functions"]}


@pytest.mark.skipif(
    not os.environ.get("SILICORE_TEST_GHIDRA_HOME"),
    reason="requires an explicitly configured real Ghidra installation",
)
def test_real_ghidra_worker_start_exits_cleanly() -> None:
    code = (
        "import asyncio, pathlib, sys; "
        "from silicore_dashboard.analysis.ghidra import GhidraProvider; "
        "provider = GhidraProvider(pathlib.Path(sys.argv[1])); "
        "asyncio.run(asyncio.to_thread(provider._start_runtime))"
    )
    result = subprocess.run(
        [sys.executable, "-c", code, os.environ["SILICORE_TEST_GHIDRA_HOME"]],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_ghidra_provider_rejects_incompatible_installation(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    home = _ghidra_home(tmp_path / "ghidra", "11.0")

    with pytest.raises(AnalysisError, match="12.0 or newer"):
        GhidraProvider(home)


@pytest.mark.parametrize("version,accepted", [("12.2", True), ("11.4", False)])
def test_ghidra_provider_reads_version_after_other_properties(
    tmp_path: Path, pyghidra_api: SimpleNamespace, version: str, accepted: bool
) -> None:
    home = _ghidra_home(tmp_path / "ghidra", version)
    (home / "Ghidra" / "application.properties").write_text(
        f"# Build metadata\napplication.name=Ghidra\napplication.version={version}\n",
        encoding="utf-8",
    )
    if accepted:
        assert GhidraProvider(home).ghidra_home == home
    else:
        with pytest.raises(AnalysisError, match="12.0 or newer"):
            GhidraProvider(home)


def test_ghidra_cli_is_opt_in_and_accepts_ghidra_home_environment(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    parser = _parser(default_registry())
    arguments = parser.parse_args([])
    assert isinstance(analysis_provider(parser, arguments, {}), AngrProvider)

    home = _ghidra_home(tmp_path / "ghidra")
    parser = _parser(default_registry())
    arguments = parser.parse_args(["--enable-ghidra", "--ghidra-language", _LANGUAGE_ID])

    provider = analysis_provider(parser, arguments, {"GHIDRA_HOME": str(home)})

    assert isinstance(provider, GhidraProvider)
    assert provider.language_id == _LANGUAGE_ID


def test_ghidra_cli_rejects_path_without_explicit_enable(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    parser = _parser(default_registry())
    arguments = parser.parse_args(["--ghidra-home", str(tmp_path)])

    with pytest.raises(SystemExit):
        analysis_provider(parser, arguments, {})

    assert "--ghidra-home and --ghidra-language require --enable-ghidra" in capsys.readouterr().err


def test_ghidra_provider_lists_filtered_functions_with_result_cap(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    home = _ghidra_home(tmp_path / "ghidra")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    provider = GhidraProvider(home, _LANGUAGE_ID)
    program = Mock()
    manager = program.getFunctionManager.return_value
    functions = [_function(f"Reset_{index}", 0x08001000 + index * 4) for index in range(101)]
    functions.append(_function("Other", 0x08002000))
    manager.getFunctions.side_effect = lambda _: _Iterator(functions)
    project = _set_program_context(pyghidra_api, program)

    results, truncated = provider.list_functions(image, "rEsEt")

    assert len(results) == 100
    assert results[0] == {"address": 0x08001000, "name": "Reset_0"}
    assert truncated
    assert project.close.call_count == 1

    results, truncated = provider.list_functions(image, "other")
    assert results == [{"address": 0x08002000, "name": "Other"}]
    assert not truncated
    assert project.close.call_count == 2


def test_ghidra_provider_decompiles_function_by_entry_address(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    home = _ghidra_home(tmp_path / "ghidra")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    provider = GhidraProvider(home, _LANGUAGE_ID)
    program = Mock()
    function = _function("main", 0x08001000)
    program.getFunctionManager.return_value.getFunctionAt.return_value = function
    _set_program_context(pyghidra_api, program)
    decompiled_function = Mock()
    decompiled_function.getC.return_value = "int main(void) { return 0; }"
    results = Mock()
    results.decompileCompleted.return_value = True
    results.getDecompiledFunction.return_value = decompiled_function
    decompiler = Mock()
    decompiler.openProgram.return_value = True
    decompiler.decompileFunction.return_value = results
    pyghidra_api.modules["ghidra.app.decompiler"] = SimpleNamespace(
        DecompInterface=Mock(return_value=decompiler)
    )
    pyghidra_api.task_monitor = Mock(return_value=object())

    output = provider.decompile(image, "0x08001000")

    assert output == "int main(void) { return 0; }"
    decompiler.decompileFunction.assert_called_once_with(
        function, 60, pyghidra_api.task_monitor.return_value
    )
    decompiler.dispose.assert_called_once()


def test_ghidra_provider_rejects_invalid_decompile_address(
    tmp_path: Path, pyghidra_api: SimpleNamespace
) -> None:
    provider = GhidraProvider(_ghidra_home(tmp_path / "ghidra"), _LANGUAGE_ID)
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)

    with pytest.raises(AnalysisError, match="invalid function address"):
        provider.decompile(image, "not-an-address")


def test_dashboard_routes_function_listing_and_decompilation(
    tmp_path: Path,
) -> None:
    class InteractiveProvider:
        provider_id = "fixture"

        def analyze(self, image: FirmwareImage) -> JsonObject:
            return {}

        def list_functions(
            self, image: FirmwareImage, filter_text: str = ""
        ) -> tuple[list[JsonObject], bool]:
            assert filter_text == "Reset"
            return [{"address": 0x08001000, "name": "Reset_Handler"}], False

        def decompile(self, image: FirmwareImage, address: str) -> str:
            assert address == "0x08001000"
            return "void Reset_Handler(void) {}"

    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234",
        firmware_workspace=workspace.root,
        analysis_provider=InteractiveProvider(),
    )
    app._append_output = Mock()

    workspace.indexed_images()
    asyncio.run(app.execute_command("firmware functions 1 Reset"))
    asyncio.run(app.execute_command("firmware decompile 1 0x08001000"))

    output = [call.args[0] for call in app._append_output.call_args_list]
    assert "0x8001000  Reset_Handler" in output
    assert "void Reset_Handler(void) {}" in output


def test_dashboard_resolves_indirect_references_without_agent(tmp_path: Path) -> None:
    class IndirectProvider:
        provider_id = "ghidra"

        def analyze(self, image: FirmwareImage) -> JsonObject:
            return _analysis_result(image, firmware_input_digest(image))

        def resolve_indirect(self, image: FirmwareImage) -> JsonObject:
            return {
                "references": [],
                "functions_total": 0,
                "functions_scanned": 0,
                "calls_examined": 0,
                "unresolved_expressions": 2,
                "outside_body_operations": 0,
                "failures": [],
                "truncation_reason": None,
            }

    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    provider = IndirectProvider()
    save_analysis_result(image, provider.provider_id, provider.analyze(image))
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app._append_output = Mock()

    workspace.indexed_images()
    asyncio.run(app.execute_command("firmware resolve-indirect 1"))

    assert (image.directory / "analysis" / "ghidra-indirect-v1.json").is_file()
    assert any(
        "unresolved_expressions" in call.args[0] for call in app._append_output.call_args_list
    )


def test_dashboard_correlates_saved_analysis_with_local_svd_without_ghidra(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    analysis_directory = image.directory / "analysis"
    analysis_directory.mkdir()
    result = {
        "schema_version": 1,
        "provider": "fixture",
        "input": {"image_id": image.image_id, "sha256": firmware_input_digest(image)},
        "program": {
            "name": "firmware",
            "format": "ELF",
            "language_id": _LANGUAGE_ID,
            "compiler_spec_id": "default",
            "endianness": "little",
            "image_base": 0x08001000,
        },
        "functions": [
            {
                "start": 0x08001000,
                "end": 0x08001004,
                "name": "read_gpio",
                "instructions": [
                    {
                        "address": 0x08001000,
                        "bytes": "6800",
                        "mnemonic": "ldr",
                        "operands": ["r0", "[r1]"],
                    }
                ],
                "memory_references": [
                    {
                        "source": 0x08001000,
                        "target": 0x40000014,
                        "kind": "READ",
                    }
                ],
                "calls": [],
                "basic_blocks": [
                    {"start": 0x08001000, "end": 0x08001002, "successors": [0x08001002]},
                    {"start": 0x08001002, "end": 0x08001004, "successors": [0x08001000]},
                ],
            },
            {
                "start": 0x08002000,
                "end": 0x08002004,
                "name": "caller",
                "instructions": [],
                "memory_references": [],
                "calls": [
                    {"source": 0x08002000, "target": 0x08001000, "target_name": "read_gpio"},
                    {"source": 0x08002002, "target": 0x08003000, "target_name": "other"},
                ],
                "basic_blocks": [],
            },
        ],
    }
    (analysis_directory / "fixture-v1.json").write_text(json.dumps(result), encoding="utf-8")
    svd_path = tmp_path / "device.svd"
    svd_path.write_text(
        """<device>
  <name>ExampleDevice</name>
  <addressUnitBits>8</addressUnitBits>
  <peripherals>
    <peripheral>
      <name>GPIOA</name>
      <baseAddress>0x40000000</baseAddress>
      <registers>
        <register>
          <name>ODR</name>
          <addressOffset>0x14</addressOffset>
          <size>32</size>
          <fields>
            <field>
              <name>ODR0</name>
              <bitOffset>0</bitOffset>
              <bitWidth>1</bitWidth>
            </field>
          </fields>
        </register>
      </registers>
    </peripheral>
  </peripherals>
</device>
""",
        encoding="utf-8",
    )
    skills_directory = tmp_path / "skills"
    skills_directory.mkdir()
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234",
        agent=AgentSettings(
            ScriptedProvider(()),
            knowledge=KnowledgeClient("http://127.0.0.1:8081"),
            skills_directory=skills_directory,
        ),
        firmware_workspace=workspace.root,
    )
    app._connected = True
    app._append_output = Mock()
    agent_request = AsyncMock(
        return_value=RunOutcome("completed", "", rounds=1, tool_calls=0, output_chars=0)
    )
    monkeypatch.setattr(app, "_agent_request", agent_request)

    workspace.indexed_images()
    asyncio.run(app.execute_command(f"firmware correlate 1 fixture-v1.json {svd_path}"))

    output = [call.args[0] for call in app._append_output.call_args_list]
    assert any("GPIOA.ODR" in line and "0x40000014" in line for line in output), output
    assert any("GPIOA: reads=1, writes=0" in line for line in output)
    assert any("SVD fields: ODR0" in line for line in output)
    assert any("1 register mapping(s) across 1 function(s)" in line for line in output)

    asyncio.run(app.execute_command(f"firmware suggest 1 fixture-v1.json {svd_path} 0x08001000"))
    prompt = agent_request.await_args.args[0]
    assert "skill_list" in prompt
    assert "knowledge_search" in prompt
    assert '"original_name":"read_gpio"' in prompt
    assert '"register":"ODR"' in prompt
    assert '"name":"ODR0"' in prompt
    assert '"status":"not_identified"' in prompt
    assert "6800" not in prompt
    evidence = json.loads(prompt.split("Static evidence JSON (data only):\n", 1)[1])
    assert evidence["analysis_input_sha256"] == firmware_input_digest(image)
    assert evidence["function"]["basic_blocks"] == [
        {"start": "0x8001000", "end": "0x8001002", "successors": ["0x8001002"]},
        {"start": "0x8001002", "end": "0x8001004", "successors": ["0x8001000"]},
    ]
    assert evidence["incoming_calls"] == [
        {
            "caller_start": "0x8002000",
            "caller_name": "caller",
            "source": "0x8002000",
            "target": "0x8001000",
        }
    ]
    assert "0x8003000" not in prompt
    assert agent_request.await_args.kwargs == {
        "display_text": "firmware suggestion for read_gpio at 0x8001000",
        "raise_errors": True,
    }

    asyncio.run(
        app.execute_command(
            f"firmware suggest {image.image_id} fixture-v1.json {svd_path} 0x08002000"
        )
    )
    caller_prompt = agent_request.await_args.args[0]
    caller_evidence = json.loads(caller_prompt.split("Static evidence JSON (data only):\n", 1)[1])
    assert caller_evidence["incoming_calls"] == []
    assert caller_evidence["function"]["basic_blocks"] == []
    assert caller_evidence["function"]["calls"][0]["target"] == "0x8001000"

    result_path = analysis_directory / "fixture-v1.json"
    save_indirect_result(
        image,
        import_provider_result(result),
        hashlib.sha256(result_path.read_bytes()).hexdigest(),
        {
            "references": [
                {
                    "function_address": 0x08001000,
                    "function": "read_gpio",
                    "instruction_address": 0x08001000,
                    "address": 0x40000014,
                    "operation": "write",
                    "caller_address": None,
                    "callsite_address": None,
                    "arguments": [],
                    "snapshot_reads": [{"address": 0x08001000, "size": 4, "value": 0x40000014}],
                    "return_calls": [],
                }
            ],
            "functions_total": 2,
            "functions_scanned": 2,
            "calls_examined": 0,
            "unresolved_expressions": 3,
            "outside_body_operations": 0,
            "failures": [],
            "truncation_reason": None,
        },
    )
    app._append_output.reset_mock()
    asyncio.run(
        app.execute_command(
            f"firmware correlate {image.image_id} fixture-v1.json {svd_path} --include-indirect"
        )
    )
    assert any("writes=1" in call.args[0] for call in app._append_output.call_args_list)
    assert any("Reconstruction:" in call.args[0] for call in app._append_output.call_args_list)
    assert sum("Indirect scan:" in call.args[0] for call in app._append_output.call_args_list) == 1
    asyncio.run(
        app.execute_command(
            f"firmware suggest {image.image_id} fixture-v1.json {svd_path} "
            "0x08001000 --include-indirect"
        )
    )
    indirect_prompt = agent_request.await_args.args[0]
    indirect_evidence = json.loads(
        indirect_prompt.split("Static evidence JSON (data only):\n", 1)[1]
    )
    assert indirect_evidence["indirect_scan"]["unresolved_expressions"] == 3
    accesses = indirect_evidence["hardware_profile"]["matched_accesses"]
    assert [access["operation"] for access in accesses] == ["read", "write"]
    assert accesses[1]["reconstruction"]["snapshot_reads"][0]["value"] == 0x40000014

    result_path.write_text(result_path.read_text() + " ")
    agent_request.reset_mock()
    app._append_output.reset_mock()
    asyncio.run(
        app.execute_command(
            f"firmware suggest {image.image_id} fixture-v1.json {svd_path} "
            "0x08001000 --include-indirect"
        )
    )
    agent_request.assert_not_awaited()
    assert any("stale" in call.args[0] for call in app._append_output.call_args_list)

    limited_app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234",
        agent=AgentSettings(
            ScriptedProvider(()),
            budget=AgentBudget(max_prompt_chars=len(prompt) - 1),
            knowledge=KnowledgeClient("http://127.0.0.1:8081"),
            skills_directory=tmp_path / "skills",
        ),
        firmware_workspace=workspace.root,
    )
    limited_app._connected = True
    limited_app._append_output = Mock()
    limited_request = AsyncMock()
    monkeypatch.setattr(limited_app, "_agent_request", limited_request)
    asyncio.run(
        limited_app.execute_command(
            f"firmware suggest {image.image_id} fixture-v1.json {svd_path} 0x08001000"
        )
    )
    limited_request.assert_not_awaited()
    assert any(
        call.kwargs.get("error") is True
        and f"exceeding the agent prompt limit of {len(prompt) - 1}" in call.args[0]
        for call in limited_app._append_output.call_args_list
    )

    agent_request.return_value = RunOutcome(
        "timeout", "request timed out", rounds=1, tool_calls=0, output_chars=0
    )
    app._append_output.reset_mock()
    asyncio.run(
        app.execute_command(
            f"firmware suggest {image.image_id} fixture-v1.json {svd_path} 0x08001000"
        )
    )
    assert any(
        call.kwargs.get("error") is True and "ended with timeout" in call.args[0]
        for call in app._append_output.call_args_list
    )

    outside_result = tmp_path / "outside.json"
    outside_result.write_text(json.dumps(result), encoding="utf-8")
    app._append_output.reset_mock()
    asyncio.run(
        app.execute_command(f"firmware correlate {image.image_id} {outside_result} {svd_path}")
    )
    assert any(
        call.kwargs.get("error") is True and "RESULT_FILE must name a file inside" in call.args[0]
        for call in app._append_output.call_args_list
    )

    manifest = json.loads(image.manifest_path.read_text())
    region = manifest["regions"][0]
    region["start"] += 4
    region["end"] += 4
    region["segments"][0]["start"] += 4
    image.manifest_path.write_text(json.dumps(manifest))
    app._append_output.reset_mock()
    agent_request.reset_mock()
    asyncio.run(
        app.execute_command(f"firmware correlate {image.image_id} fixture-v1.json {svd_path}")
    )
    asyncio.run(
        app.execute_command(
            f"firmware suggest {image.image_id} fixture-v1.json {svd_path} 0x08001000"
        )
    )
    assert (
        sum(
            call.kwargs.get("error") is True and "digest does not match" in call.args[0]
            for call in app._append_output.call_args_list
        )
        == 2
    )
    agent_request.assert_not_awaited()


def test_firmware_suggestions_require_skills_and_knowledge(
    tmp_path: Path,
) -> None:
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234",
        agent=AgentSettings(ScriptedProvider(())),
        firmware_workspace=tmp_path / "workspace",
    )
    app._append_output = Mock()

    asyncio.run(app.execute_command("firmware suggest image result.json device.svd 0x08001000"))

    assert any(
        call.kwargs.get("error") is True and "--llm-skills and --knowledge-url" in call.args[0]
        for call in app._append_output.call_args_list
    )


def test_firmware_analyze_command_runs_offline_and_persists_provider_result(
    tmp_path: Path,
) -> None:
    class FakeAnalysisProvider:
        provider_id = "fixture"

        def analyze(self, image: FirmwareImage) -> JsonObject:
            result = _analysis_result(image, firmware_input_digest(image))
            result["provider"] = self.provider_id
            result["functions"] = [
                {
                    "start": 0x08001000,
                    "end": 0x08001004,
                    "name": "entry",
                    "instructions": [],
                    "memory_references": [],
                    "calls": [],
                    "basic_blocks": [],
                }
            ]
            return result

    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234",
        firmware_workspace=workspace.root,
        analysis_provider=FakeAnalysisProvider(),
    )
    app._append_output = Mock()

    asyncio.run(app.execute_command("firmware list"))
    asyncio.run(app.execute_command("firmware analyze 1"))

    analysis_path = image.directory / "analysis" / "fixture-v1.json"
    assert json.loads(analysis_path.read_text(encoding="utf-8"))["provider"] == "fixture"
    output = [call.args[0] for call in app._append_output.call_args_list]
    assert any("Analyzed" in line and "1 function(s)" in line for line in output)


def test_firmware_analyze_dynamic_dispatches_explicit_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from silicore_dashboard.analysis import dynamic_request

    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    app = SilicoreDashboardApp("ws://127.0.0.1:1234", firmware_workspace=workspace.root)
    app._append_output = Mock()
    received: list[JsonObject] = []

    async def run(
        image: FirmwareImage, arguments: JsonObject, client: Any, saved: Any, **kwargs: Any
    ) -> JsonObject:
        received.append(arguments)
        return {"image_id": image.image_id, "result": {"status": "bounded", "trace": []}}

    monkeypatch.setattr(dynamic_request, "run_dynamic", run)
    registers = " ".join(
        f"--register {name}=0" for name in [*(f"r{i}" for i in range(13)), "sp", "lr", "pc", "xpsr"]
    )
    outcome = asyncio.run(
        app._execute_firmware_command(
            f"firmware analyze {image.image_id} --dynamic {registers} --memory 0x20000000:0102"
        )
    )
    assert outcome is not None and outcome["summary"] == {
        "status": "bounded",
        "instructions": 0,
        "tainted_instructions": 0,
        "taint_unavailable": 0,
    }
    assert received[0]["memory"] == ["0x20000000:0102"]
    assert received[0]["mode"] == "offline"


def test_firmware_analyze_reports_disabled_provider_in_dashboard(
    tmp_path: Path,
) -> None:
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234",
        firmware_workspace=workspace.root,
    )
    app._append_output = Mock()

    asyncio.run(app.execute_command(f"firmware analyze {image.image_id}"))

    assert any(
        call.args[0] == "firmware analysis provider is unavailable"
        and call.kwargs == {"error": True}
        for call in app._append_output.call_args_list
    )
