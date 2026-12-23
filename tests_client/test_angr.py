# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Tests for the angr firmware analysis provider."""

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
import importlib
import json
import platform
from pathlib import Path
import shutil
import struct
import subprocess
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

from jsonschema import Draft202012Validator
from google.protobuf.runtime_version import VersionError
import pytest
from textual.widgets import Input, RichLog, TabbedContent, Tree

from silicore_analysis import AnalysisImportError, import_provider_result
from silicore_audit.model import Evidence
from silicore_dashboard.analysis import AnalysisError, save_analysis_result
import silicore_dashboard.analysis.angr as angr_module
from silicore_dashboard.analysis.angr import AngrProvider
from silicore_dashboard.analysis.raw_architecture import select_raw_architecture
from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.cli import _parser, analysis_provider
from silicore_dashboard.firmware import FirmwareImage, FirmwareWorkspace, firmware_input_digest
from silicore_dashboard.llm.firmware_evidence import firmware_evidence_page, load_firmware_analysis
from silicore_dashboard.llm.registry import default_registry
from silicore_dashboard.reverse_screen import ReversePanel
from test_firmware import FakeDumpRpc, _candidate
from test_llm_elf import TEXT_ADDRESS, _elf_bytes


def test_default_angr_loads_on_analysis_and_reports_missing_dependency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = Mock(side_effect=ImportError("angr"))
    monkeypatch.setattr(angr_module, "importlib", SimpleNamespace(import_module=missing))
    parser = _parser(default_registry())
    provider = analysis_provider(parser, parser.parse_args([]), {"GHIDRA_HOME": "/unused"})
    assert isinstance(provider, AngrProvider)
    missing.assert_not_called()
    workspace = FirmwareWorkspace(tmp_path / "images")
    raw = tmp_path / "image.bin"
    raw.write_bytes(b"\x00\xbf")
    image = workspace.import_image(raw, 0x08000000)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app._append_output = Mock()
    asyncio.run(app.execute_command("firmware list"))
    asyncio.run(app.execute_command(f"firmware analyze {image.image_id}"))
    assert any(image.image_id in call.args[0] for call in app._append_output.call_args_list)
    assert any(
        "reinstall silicore-toolkit" in call.args[0] and call.kwargs.get("error")
        for call in app._append_output.call_args_list
    )
    with pytest.raises(SystemExit):
        parser.parse_args(["--enable-angr"])
    assert "unrecognized arguments: --enable-angr" in capsys.readouterr().err


@pytest.mark.parametrize(
    "command",
    [
        "firmware cfg {image_id}",
        "firmware analyze {image_id}",
        "firmware paths {image_id} 0x1000 0x1002",
    ],
)
def test_dashboard_reports_incompatible_protobuf_without_crashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    source = tmp_path / "firmware.elf"
    source.write_bytes(_elf_bytes())
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = workspace.import_image(source)
    original_import = importlib.import_module

    def failing_import(name: str) -> object:
        if name == "angr":
            raise VersionError("gencode 7.35.1 runtime 6.33.6")
        return original_import(name)

    monkeypatch.setattr(angr_module, "importlib", SimpleNamespace(import_module=failing_import))
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=AngrProvider()
    )
    app._append_output = Mock()

    asyncio.run(app.execute_command(command.format(image_id=image.image_id)))
    assert any(
        "gencode 7.35.1 runtime 6.33.6" in call.args[0]
        and "Protobuf" in call.args[0]
        and call.kwargs.get("error") is True
        for call in app._append_output.call_args_list
    )
    asyncio.run(app.execute_command("firmware list"))
    assert any(image.image_id in call.args[0] for call in app._append_output.call_args_list)


def test_angr_normalizes_thumb_addresses_and_reports_incomplete_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    instruction = SimpleNamespace(
        address=0x1001, bytes=b"\x00\xbf", mnemonic="bl", op_str="", group=lambda _: True
    )
    incomplete = SimpleNamespace(
        address=0x1003, bytes=b"\x00\xbf", mnemonic="nop", op_str="", group=lambda _: False
    )
    node = SimpleNamespace(addr=0x1001)
    graph = SimpleNamespace(nodes=[node], successors=lambda _: [])
    block = SimpleNamespace(addr=0x1001, size=2, capstone=SimpleNamespace(insns=[instruction]))
    short_block = SimpleNamespace(addr=0x1003, size=4, capstone=SimpleNamespace(insns=[incomplete]))
    function = SimpleNamespace(
        addr=0x1001,
        name="main",
        blocks=[block, short_block],
        graph=graph,
        get_call_sites=lambda: [0x1001, 0x1003],
        get_call_target=lambda _: 0x1021,
    )
    functions = {0x1001: function, 0x1021: SimpleNamespace(addr=0x1021, name="callee")}
    cfg = SimpleNamespace(kb=SimpleNamespace(functions=functions))
    project = SimpleNamespace(
        arch=SimpleNamespace(name="ARMCortexM", bits=32, memory_endness="Iend_LE"),
        loader=SimpleNamespace(
            main_object=SimpleNamespace(
                contains_addr=lambda addr: addr == 0x1000,
                mapped_base=0x1000,
            )
        ),
    )
    monkeypatch.setattr(
        angr_module,
        "importlib",
        SimpleNamespace(import_module=lambda _: SimpleNamespace(CS_GRP_CALL=2)),
    )
    result = AngrProvider._export(project, cfg, "image", "0" * 64, "test")
    analysis = import_provider_result(result)
    assert analysis.functions[0].start == 0x1000
    assert analysis.functions[0].instructions[0].address == 0x1000
    assert analysis.functions[0].calls[0].target == 0x1020
    assert len(analysis.functions[0].calls) == 1
    assert "1 incompletely decoded block" in analysis.limitations[-1]
    assert "1 unresolved call site" in analysis.limitations[-1]
    monkeypatch.setattr(angr_module, "_MAX_INSTRUCTIONS", 0)
    with pytest.raises(AnalysisError, match="instruction limit exceeded"):
        AngrProvider._export(project, cfg, "image", "0" * 64, "test")


def test_angr_dashboard_elf_analysis_and_limitations(tmp_path: Path) -> None:
    if shutil.which("gcc") is None:
        pytest.skip("gcc is required")
    source = tmp_path / "example.c"
    source.write_text(
        "__attribute__((noinline)) int input(int n) { return n + 1; }\n"
        "int main(void) { return input(2); }\n",
        encoding="utf-8",
    )
    binary = tmp_path / "example.elf"
    subprocess.run(["gcc", "-O0", "-no-pie", str(source), "-o", str(binary)], check=True)
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = workspace.import_image(binary)
    parser = _parser(default_registry())
    provider = analysis_provider(parser, parser.parse_args([]), {})
    assert isinstance(provider, AngrProvider)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app._append_output = Mock()
    result = asyncio.run(app._execute_firmware_command(f"firmware analyze {image.image_id}"))
    assert result is not None
    assert result["provider"] == "angr"
    assert result["limitations"]
    analysis, digest = load_firmware_analysis(image, "angr")
    main = next(function for function in analysis.functions if function.name == "main")
    assert any(call.target_name == "input" for call in main.calls)
    assert main.instructions
    assert not main.memory_references
    page = firmware_evidence_page(analysis, digest, "input_sources", 0, 10, None, None)
    assert page["analysis_limitations"] == list(analysis.limitations)
    assert analysis.limitations[1] in Evidence.analysis("app", analysis, digest).limitation
    document = json.loads((image.directory / "analysis" / "angr-v1.json").read_text())
    schema = json.loads(
        (
            Path(__file__).parents[1]
            / "dashboard/src/silicore_dashboard/schemas/firmware-analysis-v1.schema.json"
        ).read_text()
    )
    Draft202012Validator(schema).validate(document)
    document["limitations"] = ["x"] * 33
    with pytest.raises(AnalysisImportError, match="size limit"):
        import_provider_result(document)
    artifact = image.directory / image.manifest["artifacts"][0]["path"]
    data = bytearray(artifact.read_bytes())
    data[-1] ^= 1
    artifact.write_bytes(data)
    with pytest.raises(AnalysisError, match="digest"):
        provider.analyze(image)
    with pytest.raises((ValueError, AnalysisError), match="digest"):
        load_firmware_analysis(image, "angr")


def test_angr_rejects_ambiguous_raw_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class EngineError(Exception):
        pass

    module = SimpleNamespace(
        errors=SimpleNamespace(AngrError=EngineError, SimError=EngineError),
        claripy=SimpleNamespace(errors=SimpleNamespace(ClaripyError=EngineError)),
        CLEError=EngineError,
        PyVEXError=EngineError,
        ArchError=EngineError,
        CsError=EngineError,
        VersionError=VersionError,
    )
    monkeypatch.setattr(
        angr_module,
        "importlib",
        SimpleNamespace(import_module=lambda _: module),
    )
    raw = tmp_path / "image.bin"
    raw.write_bytes(b"\x00\xbf")
    image = FirmwareWorkspace(tmp_path / "images").import_image(raw, 0x08000000)
    with pytest.raises(AnalysisError, match="architecture is ambiguous or unsupported"):
        AngrProvider().analyze(image)


def test_dashboard_cfg_detects_and_analyzes_raw_cortex_m(tmp_path: Path) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(
        struct.pack("<II", 0x20002000, 0x08000009) + bytes.fromhex("0120002800d002217047") * 16
    )
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234",
        firmware_workspace=tmp_path / "images",
        analysis_provider=AngrProvider(),
    )
    app._append_output = Mock()

    asyncio.run(app.execute_command(f'firmware read "{source}" --address 0x08000000'))
    listing = asyncio.run(app._execute_firmware_command("firmware list"))
    assert listing is not None
    detection = asyncio.run(app._execute_firmware_command("firmware architecture 1"))
    assert detection is not None and detection["automatic_architecture"] == "cortex-m"
    asyncio.run(app._execute_firmware_command("firmware select 1"))
    result = asyncio.run(app._execute_firmware_command("firmware cfg"))
    image = app._firmware_workspace.get_image(listing["images"][0]["image_id"])
    assert image is not None and result is not None
    assert result["functions"] > 0
    analysis, _ = load_firmware_analysis(image, "angr")
    assert analysis.program.format == "BIN"
    assert analysis.program.image_base == 0x08000000
    assert analysis.sha256 == firmware_input_digest(image)
    assert any("Capstone/vector heuristic" in item for item in analysis.limitations)
    paths = asyncio.run(
        app._execute_firmware_command("firmware reachability 0x08000009 0x0800000b")
    )
    assert paths is not None and paths["status"] == "found"
    assert "cortex-m" in paths["assumptions"]["raw_model"]


def test_dashboard_firmware_commands_work_without_server(tmp_path: Path) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(
        struct.pack("<II", 0x20002000, 0x08000009) + bytes.fromhex("0120002800d002217047") * 16
    )
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = workspace.import_image(source, 0x08000000)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=AngrProvider()
    )
    app.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))
    app.client.request = AsyncMock()

    async def exercise() -> None:
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            command = app.query_one("#command", Input)
            for value in ("firmware", "firmware list", "firmware select 1", "firmware cfg"):
                command.value = value
                command.focus()
                await pilot.press("enter")
                await pilot.pause()
            for _ in range(100):
                if (image.directory / "analysis" / "angr-v1.json").is_file():
                    break
                await pilot.pause(0.1)
            output = "\n".join(
                line.text for line in app.query_one("#command-output", RichLog).lines
            )
            assert f"Selected firmware {image.image_id}" in output
            assert (image.directory / "analysis" / "angr-v1.json").is_file()
            assert "Not connected to pyGdbServer" not in output
            for value in ("firmware candidates", "firmware dump 1"):
                command.value = value
                command.focus()
                await pilot.press("enter")
                await pilot.pause()
            output = "\n".join(
                line.text for line in app.query_one("#command-output", RichLog).lines
            )
            assert output.count("Not connected to pyGdbServer") == 2
            app.client.request.assert_not_called()

    asyncio.run(exercise())


def test_offline_reverse_recovers_concrete_cortex_m_mmio(tmp_path: Path) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(
        struct.pack("<II", 0x20002000, 0x08000009)
        + bytes.fromhex("02480121016041607047000000000048")
    )
    svd = tmp_path / "device.svd"
    svd.write_text(
        "<device><name>STM32Test</name><peripherals><peripheral><name>GPIOA</name>"
        "<baseAddress>0x48000000</baseAddress><registers><register><name>MODER</name>"
        "<addressOffset>0</addressOffset><size>32</size></register>"
        "<register><name>OTYPER</name><addressOffset>4</addressOffset><size>32</size>"
        "</register></registers>"
        "</peripheral></peripherals></device>"
    )
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = workspace.import_image(source, 0x08000000)
    select_raw_architecture(image, "cortex-m", 0x08000009)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=AngrProvider()
    )
    app.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))
    app.client.request = AsyncMock()

    async def run() -> None:
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await app.execute_command(f'svd read "{svd}"')
            await app.execute_command("firmware list")
            result = await app._execute_firmware_command("firmware reverse 1")
            assert result is not None
            assert result["mmio_mappings"] >= 2
            assert result["reference_sha256"] is not None
            assert "operator-selected entry" in result["entrypoint"]
            app.query_one("#central-tabs", TabbedContent).active = "reverse-tab-image"
            await pilot.pause(0.3)
            tree = app.query_one("#reverse-call-tree", Tree)
            assert tree.display and tree.region.height >= 5
            assert any(
                "configure_gpioa" in str(node.label) and "[proposal" in str(node.label)
                for node in tree.root.children
            )
            app.client.request.assert_not_called()

    asyncio.run(run())


@pytest.mark.parametrize("position", ["before", "after"])
def test_offline_reverse_reports_blocks_outside_their_function(
    tmp_path: Path, position: str
) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(
        struct.pack("<II", 0x20002000, 0x08000009)
        + bytes.fromhex("02480121016041607047000000000048")
    )
    svd = tmp_path / "device.svd"
    svd.write_text(
        "<device><name>STM32Test</name><peripherals><peripheral><name>GPIOA</name>"
        "<baseAddress>0x48000000</baseAddress><registers><register><name>MODER</name>"
        "<addressOffset>0</addressOffset><size>32</size></register>"
        "</registers></peripheral></peripherals></device>"
    )
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = workspace.import_image(source, 0x08000000)
    select_raw_architecture(image, "cortex-m", 0x08000009)
    provider = AngrProvider()
    result = json.loads(json.dumps(provider.analyze(image)))
    reset = next(item for item in result["functions"] if item["start"] == 0x08000008)
    if position == "before":
        owner = {
            **reset,
            "start": reset["end"] + 4,
            "end": reset["end"] + 6,
            "name": "other_function",
            "instructions": [],
            "calls": [],
            "basic_blocks": [reset["basic_blocks"][0]],
        }
        result["functions"].append(owner)
    else:
        owner = next(item for item in result["functions"] if item["start"] == 0x08000000)
        owner["basic_blocks"].append(reset["basic_blocks"][0])
    save_analysis_result(image, provider.provider_id, result)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))

    async def run() -> None:
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await app.execute_command(f'svd read "{svd}"')
            reverse = await app._execute_firmware_command(f"firmware reverse {image.image_id}")
            assert reverse is not None and reverse["mmio_mappings"] >= 1
            assert any("outside function" in item for item in reverse["limitations"])
            assert any("BlockOutsideFunction: 1" in item for item in reverse["limitations"])
            app.query_one("#central-tabs", TabbedContent).active = "reverse-tab-image"
            await pilot.pause()
            panel = app.query_one(ReversePanel)
            assert panel._snapshot is not None
            assert app.query_one("#reverse-call-tree", Tree).root.children

    asyncio.run(run())


def test_offline_reverse_real_dump_without_svd(tmp_path: Path) -> None:
    data = struct.pack("<II", 0x20002000, 0x08000009) + bytes.fromhex("00207047")
    candidate = {**_candidate(), "end": 0x08000000 + len(data)}
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = asyncio.run(
        workspace.dump_region(
            FakeDumpRpc({0: data}), "a" * 64, candidate, {"architecture": "armv7-m"}
        )
    )
    select_raw_architecture(image, "cortex-m", 0x08000009)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=AngrProvider()
    )
    app.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))
    app.client.request = AsyncMock()

    async def run() -> None:
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await app.execute_command("firmware list")
            await app.execute_command("firmware reverse 1")
            panel = app.query_one(ReversePanel)
            assert panel._snapshot is not None, "\n".join(
                line.text for line in app.query_one("#command-output", RichLog).lines
            )
            assert panel._snapshot.profile is None
            assert panel._snapshot.analysis.functions
            assert "No SVD" in str(app.query_one("#reverse-status").render())
            app.query_one("#central-tabs", TabbedContent).active = "reverse-tab-image"
            await pilot.pause()
            assert app.query_one("#reverse-call-tree", Tree).root.children
            app.client.request.assert_not_called()

    asyncio.run(run())


def test_memory_scan_reports_simulation_errors_as_partial_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(struct.pack("<II", 0x20002000, 0x08000009) + bytes.fromhex("00207047"))
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = workspace.import_image(source, 0x08000000)
    select_raw_architecture(image, "cortex-m", 0x08000009)
    provider = AngrProvider()
    save_analysis_result(image, provider.provider_id, provider.analyze(image))
    analysis, _ = load_firmware_analysis(image, provider.provider_id)
    original = angr_module.verified_angr_project

    @contextmanager
    def project_with_failing_block(image: FirmwareImage) -> Iterator[tuple[Any, Any, str, Any]]:
        with original(image) as (angr, project, digest, model):

            def fail(*args: object, **kwargs: object) -> None:
                raise angr.errors.SimError("unsupported operation")

            monkeypatch.setattr(project.factory, "successors", fail)
            yield angr, project, digest, model

    monkeypatch.setattr(angr_module, "verified_angr_project", project_with_failing_block)
    scan = provider.resolve_memory_references(image, analysis)
    assert any(
        "block(s) could not be scanned" in item for item in scan.limitations
    ), scan.limitations
    assert any("SimError: unsupported operation" in item for item in scan.limitations)


def test_angr_reports_claripy_error_outside_memory_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(struct.pack("<II", 0x20002000, 0x08000009) + bytes.fromhex("00207047"))
    image = FirmwareWorkspace(tmp_path / "images").import_image(source, 0x08000000)
    select_raw_architecture(image, "cortex-m", 0x08000009)
    angr = importlib.import_module("angr")

    def fail_project(*args: Any, **kwargs: Any) -> None:
        raise angr.claripy.errors.ClaripyTypeError("invalid symbolic expression")

    monkeypatch.setattr(angr, "Project", fail_project)
    with pytest.raises(AnalysisError, match="invalid symbolic expression"):
        AngrProvider().analyze(image)


def test_offline_reverse_continues_after_claripy_type_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(
        struct.pack("<II", 0x20002000, 0x08000009)
        + bytes.fromhex("00f001f87047000002480121016041607047000000000048")
    )
    svd = tmp_path / "device.svd"
    svd.write_text(
        "<device><name>STM32Test</name><peripherals><peripheral><name>GPIOA</name>"
        "<baseAddress>0x48000000</baseAddress><registers><register><name>MODER</name>"
        "<addressOffset>0</addressOffset><size>32</size></register>"
        "</registers></peripheral></peripherals></device>"
    )
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = workspace.import_image(source, 0x08000000)
    select_raw_architecture(image, "cortex-m", 0x08000009)
    provider = AngrProvider()
    save_analysis_result(image, provider.provider_id, provider.analyze(image))
    original = angr_module.verified_angr_project
    scanned = 0

    @contextmanager
    def project_with_failing_block(image: FirmwareImage) -> Iterator[tuple[Any, Any, str, Any]]:
        nonlocal scanned
        with original(image) as (angr, project, digest, model):
            successors = project.factory.successors

            def fail_first(*args: Any, **kwargs: Any) -> Any:
                nonlocal scanned
                scanned += 1
                if scanned == 1:
                    claripy = angr.claripy
                    return claripy.If(
                        claripy.BoolS("condition"), claripy.BVV(0, 24), claripy.BVV(0, 32)
                    )
                return successors(*args, **kwargs)

            monkeypatch.setattr(project.factory, "successors", fail_first)
            yield angr, project, digest, model

    monkeypatch.setattr(angr_module, "verified_angr_project", project_with_failing_block)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))

    async def run() -> None:
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await app.execute_command(f'svd read "{svd}"')
            result = await app._execute_firmware_command(f"firmware reverse {image.image_id}")
            assert result is not None
            assert scanned > 1
            assert result["mmio_mappings"] >= 1
            assert any("1 block(s) could not be scanned" in item for item in result["limitations"])
            assert any("ClaripyTypeError: 1" in item for item in result["limitations"])
            assert any("ClaripyTypeError" in item for item in result["limitations"])
            assert app.query_one(ReversePanel)._snapshot is not None

    asyncio.run(run())


def test_selected_firmware_path_commands_and_explicit_override(tmp_path: Path) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"\x00\xbf" * 16)
    workspace = FirmwareWorkspace(tmp_path / "images")
    first = workspace.import_image(source, 0x1000)
    second = workspace.import_image(source, 0x2000)
    provider = Mock(spec=AngrProvider)
    provider.explore_paths.return_value = {"status": "found"}
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app._append_output = Mock()

    async def run() -> None:
        listing = await app._execute_firmware_command("firmware list")
        assert listing is not None
        indexes = {item["image_id"]: item["index"] for item in listing["images"]}
        await app._execute_firmware_command(f"firmware select {indexes[first.image_id]}")
        await app._execute_firmware_command(
            "firmware paths --register r0=0 0x1000 0x1002 --max-steps 4"
        )
        await app._execute_firmware_command("firmware check-path 0x1000 0x1002 0x1004")
        await app._execute_firmware_command(
            f"firmware reachability {indexes[second.image_id]} 0x2000 0x2002"
        )
        calls = provider.explore_paths.call_args_list
        assert [call.args[0].image_id for call in calls] == [
            first.image_id,
            first.image_id,
            second.image_id,
        ]
        assert [call.args[1] for call in calls] == ["paths", "check-path", "reachability"]
        assert calls[0].args[2]["image_id"] == first.image_id
        assert calls[2].args[2]["image_id"] == second.image_id

    asyncio.run(run())


@pytest.mark.parametrize(
    ("architecture", "instruction"),
    [("aarch64", "c0035fd6"), ("riscv64", "67800000")],
)
def test_raw_cfg_requires_explicit_selection_when_detection_is_ambiguous(
    tmp_path: Path, architecture: str, instruction: str
) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(bytes.fromhex(instruction) * 32)
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = workspace.import_image(source, 0x10000)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=AngrProvider()
    )
    app._append_output = Mock()
    asyncio.run(app._execute_firmware_command("firmware list"))
    detection = asyncio.run(app._execute_firmware_command("firmware architecture 1"))
    assert detection is not None and detection["automatic_architecture"] is None
    with pytest.raises(AnalysisError, match="ambiguous or unsupported"):
        asyncio.run(app._execute_firmware_command("firmware cfg 1"))
    asyncio.run(
        app._execute_firmware_command(
            f"firmware architecture 1 --select {architecture} --entry 0x10000"
        )
    )
    selected = asyncio.run(app._execute_firmware_command("firmware architecture 1"))
    assert selected is not None and selected["selected"]["architecture"] == architecture
    result = asyncio.run(app._execute_firmware_command("firmware cfg 1"))
    assert result is not None and result["image_id"] == image.image_id
    assert any("operator-selected" in item for item in result["limitations"])


def test_raw_architecture_selection_rejects_outside_entry_and_stale_settings(
    tmp_path: Path,
) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(bytes.fromhex("c0035fd6") * 32)
    workspace = FirmwareWorkspace(tmp_path / "images")
    image = workspace.import_image(source, 0x10000)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=AngrProvider()
    )
    app._append_output = Mock()
    asyncio.run(app._execute_firmware_command("firmware list"))
    with pytest.raises(AnalysisError, match="inside"):
        asyncio.run(
            app._execute_firmware_command(
                "firmware architecture 1 --select aarch64 --entry 0x20000"
            )
        )
    asyncio.run(
        app._execute_firmware_command("firmware architecture 1 --select aarch64 --entry 0x10000")
    )
    settings = image.directory / "analysis" / "raw-model-v1.json"
    document = json.loads(settings.read_text())
    document["sha256"] = "0" * 64
    settings.write_text(json.dumps(document))
    with pytest.raises(AnalysisError, match="does not match"):
        asyncio.run(app._execute_firmware_command("firmware cfg 1"))


def test_angr_bounded_paths_constraints_and_reachability(tmp_path: Path) -> None:
    if shutil.which("gcc") is None or shutil.which("nm") is None:
        pytest.skip("gcc and nm are required")
    if platform.machine() != "x86_64":
        pytest.skip("fixture uses x86-64 assembly")
    assembly = tmp_path / "branch.s"
    assembly.write_text(
        ".text\n.global branch_test, branch_yes, branch_no\n"
        "branch_test:\n test %edi,%edi\n je branch_yes\n"
        "branch_no:\n mov $2,%eax\n ret\n"
        "branch_yes:\n mov $1,%eax\n ret\n"
        '.section .note.GNU-stack,"",@progbits\n',
        encoding="utf-8",
    )
    source = tmp_path / "main.c"
    source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
    binary = tmp_path / "branch.elf"
    subprocess.run(["gcc", "-no-pie", str(source), str(assembly), "-o", str(binary)], check=True)
    symbols = {
        parts[2]: int(parts[0], 16)
        for line in subprocess.check_output(["nm", str(binary)], text=True).splitlines()
        if len(parts := line.split()) == 3 and parts[2].startswith("branch_")
    }
    image = FirmwareWorkspace(tmp_path / "images").import_image(binary)
    provider = AngrProvider()
    start, yes = f"0x{symbols['branch_test']:x}", f"0x{symbols['branch_yes']:x}"
    args = {"start": start, "target": yes, "registers": ["edi=0"], "max_steps": 8}
    found = provider.explore_paths(image, "paths", args)
    assert found["status"] == "found"
    paths = found["paths"]
    assert isinstance(paths, list) and isinstance(paths[0], dict)
    assert paths[0]["satisfiable"] is True
    assert paths[0]["constraints"]
    checked = provider.explore_paths(
        image, "check-path", {"start": start, "path": paths[0]["path"], "registers": ["edi=0"]}
    )
    assert checked["status"] == "found"
    rejected = provider.explore_paths(
        image, "check-path", {"start": start, "path": paths[0]["path"], "registers": ["edi=1"]}
    )
    assert rejected["status"] == "unknown"
    bounded = provider.explore_paths(
        image, "reachability", {"start": start, "target": yes, "max_steps": 1}
    )
    assert bounded["status"] == "unknown" and bounded["truncated"] is True
    missing = provider.explore_paths(
        image, "reachability", {"start": start, "target": yes, "registers": ["edi=1"]}
    )
    assert missing["status"] == "unknown"
    conflict = provider.explore_paths(
        image, "reachability", {"start": start, "target": yes, "registers": ["edi=0", "edi=1"]}
    )
    assert conflict["status"] == "initial_unsatisfiable"
    with pytest.raises(AnalysisError, match="unknown register"):
        provider.explore_paths(
            image, "paths", {"start": start, "target": yes, "registers": ["zz=1"]}
        )
    with pytest.raises(AnalysisError, match="path must start"):
        provider.explore_paths(image, "check-path", {"start": start, "path": [yes]})

    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1",
        firmware_workspace=image.directory.parent,
        analysis_provider=provider,
    )
    app._append_output = Mock()
    asyncio.run(app._execute_firmware_command("firmware list"))
    cfg = asyncio.run(app._execute_firmware_command("firmware cfg 1"))
    assert cfg is not None and cfg["provider"] == "angr" and cfg["image_id"] == image.image_id
    assert (image.directory / "analysis" / "angr-v1.json").is_file()
    cli_paths = asyncio.run(
        app._execute_firmware_command(
            f"firmware paths 1 {start} {yes} --register edi=0 --max-steps 8"
        )
    )
    assert cli_paths is not None and cli_paths["status"] == "found"
    assert cli_paths["image_id"] == image.image_id
    addresses = " ".join(paths[0]["path"])
    cli_check = asyncio.run(
        app._execute_firmware_command(f"firmware check-path 1 {start} {addresses} --register edi=0")
    )
    assert cli_check is not None and cli_check["status"] == "found"
    cli_reach = asyncio.run(
        app._execute_firmware_command(f"firmware reachability 1 {start} {yes} --register edi=1")
    )
    assert cli_reach is not None and cli_reach["status"] == "unknown"


def test_angr_path_exploration_preserves_thumb_mode(tmp_path: Path) -> None:
    source = tmp_path / "thumb.elf"
    source.write_bytes(_elf_bytes())
    image = FirmwareWorkspace(tmp_path / "images").import_image(source)
    start = TEXT_ADDRESS | 1
    result = AngrProvider().explore_paths(
        image,
        "reachability",
        {"start": f"0x{start:x}", "target": f"0x{start + 2:x}", "max_steps": 1},
    )
    assert result["status"] == "found"
    paths = result["paths"]
    assert isinstance(paths, list) and isinstance(paths[0], dict)
    assert paths[0]["path"] == [f"0x{start:x}", f"0x{start + 2:x}"]
