# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Optional static-analysis provider and Ghidra CLI tests."""

import asyncio
import hashlib
import json
from pathlib import Path
import struct
import sys
from unittest.mock import Mock

import pytest

from silicore_dashboard.analysis import AnalysisError
from silicore_dashboard.analysis.ghidra import GhidraProvider
from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.cli import _parser, analysis_provider
from silicore_dashboard.firmware import FirmwareImage, FirmwareWorkspace
from silicore_dashboard.llm.contracts import JsonObject
from silicore_dashboard.llm.registry import default_registry

_LANGUAGE_ID = "ARM:LE:32:v7"


def _ghidra_result_script() -> str:
    return f"""#!{sys.executable}
import json
from pathlib import Path
import sys

arguments = sys.argv[1:]
if "-import" not in arguments:
    raise SystemExit("missing -import")
if "-loader-baseAddr" in arguments:
    index = arguments.index("-loader-baseAddr")
    if arguments[index + 1] != "0x8001000":
        raise SystemExit("incorrect BIN load address")
if "-processor" in arguments:
    index = arguments.index("-processor")
    if arguments[index + 1] != "{_LANGUAGE_ID}":
        raise SystemExit("incorrect Ghidra language ID")
if arguments[arguments.index("-import") + 1].endswith(".elf"):
    if "-processor" in arguments or "-loader-baseAddr" in arguments:
        raise SystemExit("ELF metadata should select its loader and language")
post_script = arguments.index("-postScript")
script_arguments = arguments[post_script + 2:]
if len(script_arguments) < 4:
    raise SystemExit("missing exporter arguments")
output = Path(script_arguments[0])
image_id = script_arguments[1]
input_digest = script_arguments[2]
extra_count = int(script_arguments[3])
if len(script_arguments) != 4 + extra_count * 5:
    raise SystemExit("invalid extra-segment arguments")
if extra_count:
    if script_arguments[5] != "0x8001008":
        raise SystemExit("incorrect extra-segment address")
result = {{
    "schema_version": 1,
    "provider": "ghidra",
    "input": {{"image_id": image_id, "sha256": input_digest}},
    "program": {{
        "name": "fixture",
        "format": "Raw Binary",
        "language_id": "{_LANGUAGE_ID}",
        "compiler_spec_id": "default",
        "endianness": "little",
        "image_base": 0x8001000
    }},
    "functions": []
}}
output.write_text(json.dumps(result), encoding="utf-8")
"""


def _ghidra_home(root: Path, version: str = "11.0") -> Path:
    root.mkdir()
    (root / "Ghidra").mkdir()
    (root / "support").mkdir()
    (root / "Ghidra" / "application.properties").write_text(
        f"application.version={version}\n", encoding="utf-8"
    )
    launcher = root / "support" / "analyzeHeadless"
    launcher.write_text(_ghidra_result_script(), encoding="utf-8")
    launcher.chmod(0o755)
    return root


def _raw_image(workspace: FirmwareWorkspace, tmp_path: Path) -> FirmwareImage:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"\x00\xbf\x00\xbf")
    return workspace.import_image(source, 0x08001000)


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


def test_ghidra_provider_runs_headless_with_explicit_raw_binary_metadata(
    tmp_path: Path,
) -> None:
    home = _ghidra_home(tmp_path / "ghidra")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    provider = GhidraProvider(home, _LANGUAGE_ID)

    result = provider.analyze(image)

    assert result["provider"] == "ghidra"
    assert result["input"]["image_id"] == image.image_id
    assert result["program"]["language_id"] == _LANGUAGE_ID
    assert result["functions"] == []


def test_ghidra_provider_uses_elf_metadata_without_raw_binary_options(
    tmp_path: Path,
) -> None:
    home = _ghidra_home(tmp_path / "ghidra")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    source = tmp_path / "firmware.elf"
    source.write_bytes(_minimal_elf())
    image = workspace.import_image(source)

    result = GhidraProvider(home).analyze(image)

    assert result["input"]["image_id"] == image.image_id


def test_ghidra_provider_stages_noncontiguous_segments_without_filling_gaps(
    tmp_path: Path,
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

    result = GhidraProvider(home, _LANGUAGE_ID).analyze(image)

    assert result["input"]["image_id"] == image.image_id


def test_ghidra_provider_requires_language_metadata_for_raw_bins(tmp_path: Path) -> None:
    home = _ghidra_home(tmp_path / "ghidra")
    image = _raw_image(FirmwareWorkspace(tmp_path / "workspace"), tmp_path)

    with pytest.raises(AnalysisError, match="requires a Ghidra language ID"):
        GhidraProvider(home).analyze(image)


def test_ghidra_provider_rejects_incompatible_installation(tmp_path: Path) -> None:
    home = _ghidra_home(tmp_path / "ghidra", "9.2")

    with pytest.raises(AnalysisError, match="10.0 or newer"):
        GhidraProvider(home)


def test_ghidra_cli_is_opt_in_and_accepts_ghidra_home_environment(
    tmp_path: Path,
) -> None:
    parser = _parser(default_registry())
    arguments = parser.parse_args([])
    assert analysis_provider(parser, arguments, {}) is None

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


def test_firmware_analyze_command_runs_offline_and_persists_provider_result(
    tmp_path: Path,
) -> None:
    class FakeAnalysisProvider:
        provider_id = "fixture"

        def analyze(self, image: FirmwareImage) -> JsonObject:
            return {
                "schema_version": 1,
                "provider": self.provider_id,
                "input": {"image_id": image.image_id, "sha256": "a" * 64},
                "program": {},
                "functions": [{"start": 0x08001000}],
            }

    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234",
        firmware_workspace=workspace.root,
        analysis_provider=FakeAnalysisProvider(),
    )
    app._append_output = Mock()

    asyncio.run(app.execute_command(f"firmware analyze {image.image_id}"))

    analysis_path = image.directory / "analysis" / "fixture-v1.json"
    assert json.loads(analysis_path.read_text(encoding="utf-8"))["provider"] == "fixture"
    output = [call.args[0] for call in app._append_output.call_args_list]
    assert any("Analyzed" in line and "1 function(s)" in line for line in output)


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
        call.args[0] == "Ghidra is disabled; relaunch with --enable-ghidra"
        and call.kwargs == {"error": True}
        for call in app._append_output.call_args_list
    )
