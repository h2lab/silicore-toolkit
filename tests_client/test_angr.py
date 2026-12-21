# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Tests for the optional angr firmware analysis provider."""

import asyncio
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

from jsonschema import Draft202012Validator
import pytest

from silicore_analysis import AnalysisImportError, import_provider_result
from silicore_audit.model import Evidence
from silicore_dashboard.analysis import AnalysisError
import silicore_dashboard.analysis.angr as angr_module
from silicore_dashboard.analysis.angr import AngrProvider
from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.cli import _parser, analysis_provider
from silicore_dashboard.firmware import FirmwareWorkspace
from silicore_dashboard.llm.firmware_evidence import firmware_evidence_page, load_firmware_analysis
from silicore_dashboard.llm.registry import default_registry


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
        "silicore-toolkit[angr]" in call.args[0] and call.kwargs.get("error")
        for call in app._append_output.call_args_list
    )
    with pytest.raises(SystemExit):
        parser.parse_args(["--enable-angr"])
    assert "unrecognized arguments: --enable-angr" in capsys.readouterr().err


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


@pytest.mark.skipif(importlib.util.find_spec("angr") is None, reason="angr extra not installed")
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
            / "src/silicore_dashboard/schemas/firmware-analysis-v1.schema.json"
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


def test_angr_rejects_raw_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class EngineError(Exception):
        pass

    module = SimpleNamespace(
        errors=SimpleNamespace(AngrError=EngineError),
        CLEError=EngineError,
        PyVEXError=EngineError,
        ArchError=EngineError,
        CsError=EngineError,
    )
    monkeypatch.setattr(
        angr_module,
        "importlib",
        SimpleNamespace(import_module=lambda _: module),
    )
    raw = tmp_path / "image.bin"
    raw.write_bytes(b"\x00\xbf")
    image = FirmwareWorkspace(tmp_path / "images").import_image(raw, 0x08000000)
    with pytest.raises(AnalysisError, match="ELF artifact only"):
        AngrProvider().analyze(image)
