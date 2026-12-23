# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Focused tests for bounded concrete Triton execution."""

import importlib
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from silicore_dashboard.analysis import AnalysisError
import silicore_dashboard.analysis.triton_engine as engine
from silicore_dashboard.firmware import FirmwareImage, FirmwareWorkspace
from silicore_dashboard.llm.contracts import JsonObject
from test_llm_elf import TEXT_ADDRESS, _elf_bytes


def _image(path: Path, code: bytes, base: int = 0x1000) -> FirmwareImage:
    source = path / "firmware.bin"
    source.write_bytes(code)
    return FirmwareWorkspace(path / "images").import_image(source, base)


def _state(pc: int = 0x1000, data_address: int = 0x20000000) -> JsonObject:
    registers = {f"r{i}": 0 for i in range(13)}
    registers.update({"r0": data_address, "sp": 0x20001000, "lr": 0x1001, "pc": pc})
    registers["xpsr"] = 1 << 24
    return {"registers": registers, "memory": []}


def _real_triton() -> None:
    try:
        module = importlib.import_module("triton")
    except ImportError:
        pytest.skip("triton-library not installed")
    if not callable(getattr(module, "TritonContext", None)):
        pytest.skip("triton module is not triton-library")


def test_real_taint_and_unknown_read(tmp_path: Path) -> None:
    _real_triton()
    # ldr r1, [r0]; adds r1, #1; str r1, [r0]; ldr r2, [r0, #4]
    image = _image(tmp_path, bytes.fromhex("0168013101604268"))
    state = _state()
    state["memory"] = [{"address": 0x20000000, "bytes": "01000000"}]
    metadata: JsonObject = {"source": {"id": "capture"}}
    result = engine.execute_dynamic(image, state, 10, metadata)
    trace = cast(list[JsonObject], result["trace"])
    assert len(trace) == 3
    assert trace[0]["address"] == 0x1000
    assert "ldr" in cast(str, trace[0]["disassembly"])
    assert "r1" in cast(list[str], trace[0]["tainted_registers_after"])
    assert trace[1]["tainted"] is True
    accesses = cast(list[JsonObject], trace[2]["memory"])
    assert any(
        entry["operation"] == "write"
        and entry["value"] == 2
        and entry["tainted_after"] is True
        for entry in accesses
    )
    assert result["stop"] == {
        "reason": "unknown_memory",
        "instruction_address": 0x1006,
        "address": 0x20000004,
        "size": 4,
    }
    assert result["metadata"] == metadata
    assert result["input"] == {"image_id": image.image_id, "sha256": engine.firmware_input_identity(image)[0]}


def test_real_firmware_is_not_tainted_and_elf_segments(tmp_path: Path) -> None:
    _real_triton()
    source = tmp_path / "firmware.elf"
    source.write_bytes(_elf_bytes())
    image = FirmwareWorkspace(tmp_path / "images").import_image(source)
    result = engine.execute_dynamic(image, _state(TEXT_ADDRESS), 1, {})
    trace = cast(list[JsonObject], result["trace"])
    assert trace[0]["tainted"] is False
    assert trace[0]["address"] == TEXT_ADDRESS
    assert result["stop"] == {"reason": "max_steps", "limit": 1}


@pytest.mark.parametrize(
    ("code", "reason"),
    [("00de", "unsupported_instruction"), ("7047", "invalid_thumb_state"), ("00f0", "unknown_instruction_bytes")],
)
def test_real_stops_explicitly(tmp_path: Path, code: str, reason: str) -> None:
    _real_triton()
    image = _image(tmp_path, bytes.fromhex(code))
    state = _state()
    cast(dict[str, int], state["registers"])["lr"] = 0x1000
    result = engine.execute_dynamic(image, state, 3, {})
    assert cast(JsonObject, result["stop"])["reason"] == reason


@pytest.mark.parametrize("limit", [0, 1025, True, -1])
def test_invalid_limit(tmp_path: Path, limit: int) -> None:
    image = _image(tmp_path, b"\x00\xbf")
    with pytest.raises(AnalysisError, match="max_steps"):
        engine.execute_dynamic(image, _state(), limit, {})


@pytest.mark.parametrize(
    "change",
    ["missing_register", "missing_memory", "thumb", "xpsr", "pc", "hex", "overlap", "range"],
)
def test_invalid_state(tmp_path: Path, change: str) -> None:
    image = _image(tmp_path, b"\x00\xbf")
    state = _state()
    registers = cast(dict[str, int], state["registers"])
    if change == "missing_register":
        del registers["r4"]
    elif change == "missing_memory":
        del state["memory"]
    elif change == "thumb":
        registers["xpsr"] = 0
    elif change == "xpsr":
        registers["xpsr"] |= 1
    elif change == "pc":
        registers["pc"] |= 1
    elif change == "hex":
        state["memory"] = [{"address": 0, "bytes": "f"}]
    elif change == "overlap":
        state["memory"] = [{"address": 0, "bytes": "ffff"}, {"address": 1, "bytes": "ff"}]
    else:
        state["memory"] = [{"address": 0xFFFFFFFF, "bytes": "ffff"}]
    with pytest.raises(AnalysisError):
        engine.execute_dynamic(image, state, 1, {})


def test_dependency_name_collision(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    image = _image(tmp_path, b"\x00\xbf")
    monkeypatch.setattr(engine.importlib, "import_module", lambda _: SimpleNamespace())
    with pytest.raises(AnalysisError, match="TritonContext"):
        engine.execute_dynamic(image, _state(), 1, {})


def test_changed_image_is_rejected_after_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _real_triton()
    image = _image(tmp_path, b"\x00\xbf")
    original = engine._run

    def mutate(*args: object) -> tuple[list[object], JsonObject]:
        result = original(*args)  # type: ignore[arg-type]
        artifact = image.directory / image.manifest["artifacts"][0]["path"]
        artifact.write_bytes(b"\x01\xbf")
        return result  # type: ignore[return-value]

    monkeypatch.setattr(engine, "_run", mutate)
    with pytest.raises(AnalysisError, match="verify firmware|changed"):
        engine.execute_dynamic(image, _state(), 1, {})
