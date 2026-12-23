# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Boundaries for explicit dynamic-analysis captures."""

import asyncio
from dataclasses import asdict, replace
import json
import stat
from pathlib import Path
import struct
from typing import Any
from unittest.mock import Mock

import pytest

from silicore_dashboard.analysis.dynamic_request import (
    _save_private_result,
    parse_memory,
    project_metadata,
    run_dynamic,
    summarize_dynamic,
)
from silicore_dashboard.analysis.provider import AnalysisError
from silicore_dashboard.audit import ProjectContext
from silicore_dashboard.firmware import FirmwareImage, FirmwareWorkspace
from silicore_dashboard.llm.contracts import (
    ContextFact,
    MemoryMapContext,
    MemoryRegion,
    TargetContext,
)
from silicore_dashboard.project_state import save_discovery_context, save_local_svd
from silicore_dashboard.projects import Projects
from test_audit import _loaded
import hashlib


@pytest.mark.parametrize(
    "ranges",
    [
        ["0x1000:00", "0x1000:01"],
        ["0xffffffff:0000"],
        ["0x1000:0"],
        ["0x1000:00" * 17],
    ],
)
def test_offline_ranges_reject_overlap_invalid_and_oversized(ranges: list[str]) -> None:
    with pytest.raises(AnalysisError):
        parse_memory(ranges, target=False)


def test_existing_dynamic_result_must_remain_private(tmp_path: Path) -> None:
    path = tmp_path / "trace.json"
    _save_private_result(path, b"private")
    _save_private_result(path, b"private")
    path.chmod(0o644)
    with pytest.raises(AnalysisError, match="not private"):
        _save_private_result(path, b"private")


def test_summary_counts_unknown_taint_without_disclosing_trace() -> None:
    summary = summarize_dynamic(
        {
            "status": "bounded",
            "initial_state": {"memory": "private"},
            "trace": [{"tainted": True}, {"tainted": False}, {"tainted": None}],
        }
    )
    assert summary == {
        "status": "bounded",
        "instructions": 3,
        "tainted_instructions": 1,
        "taint_unavailable": 1,
    }


@pytest.mark.parametrize("trace", [None, [None]])
def test_summary_rejects_invalid_trace(trace: Any) -> None:
    with pytest.raises(AnalysisError, match="invalid trace"):
        summarize_dynamic({"trace": trace})


def _context() -> TargetContext:
    known = ContextFact("known", "test")
    return TargetContext(
        "context",
        known,
        known,
        known,
        known,
        known,
        known,
        MemoryMapContext((), "test"),
        ContextFact(None, "test", "no SVD loaded"),
    )


class _Target:
    def __init__(self, *, stopped: bool = True, change_registers: bool = False) -> None:
        self.requests: list[tuple[str, Any]] = []
        self.stopped = stopped
        self.change_registers = change_registers
        self.captures = 0

    async def request(self, method: str, params: Any = None, timeout: float = 60.0) -> Any:
        self.requests.append((method, params))
        if method == "target.context":
            return json.loads(json.dumps(asdict(_context())))
        if method == "target.status":
            return {"state": "stopped" if self.stopped else "running"}
        if method == "diagnostics.registers":
            self.captures += 1
            return {
                "registers": [
                    {
                        "name": name,
                        "value": self.captures if self.change_registers else 0,
                        "unavailable_reason": None,
                    }
                    for name in params["names"]
                ]
            }
        if method == "mi.execute":
            return {
                "class": "done",
                "record": 'done,memory=[{begin="0x20000000",offset="0x0",'
                'end="0x20000002",contents="1122"}]',
            }
        raise AssertionError(method)


def test_target_capture_is_explicit_and_saved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from silicore_dashboard.analysis import triton_engine

    captured: dict[str, Any] = {}

    def engine(image: Any, state: Any, max_steps: Any, metadata: Any) -> dict[str, Any]:
        captured.update(state)
        return {"status": "bounded", "trace": [], "metadata": metadata}

    monkeypatch.setattr(triton_engine, "execute_dynamic", engine)
    target = _Target()
    image = FirmwareImage("image", tmp_path, {})
    outcome = asyncio.run(
        run_dynamic(
            image,
            {"mode": "target", "memory": ["0x20000000:2"], "max_steps": 1},
            target,
            None,
        )
    )
    assert captured["memory"] == [{"address": 0x20000000, "bytes": "1122"}]
    assert [name for name, _ in target.requests].count("mi.execute") == 1
    path = tmp_path / "analysis" / str(outcome["result_file"])
    result = json.loads(path.read_text())
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert result["initial_state"]["memory"] == captured["memory"]


def test_target_svd_metadata_is_used_without_additional_memory_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from silicore_dashboard.analysis import triton_engine

    class TargetWithSvd(_Target):
        async def request(self, method: str, params: Any = None, timeout: float = 60.0) -> Any:
            if method == "target.context":
                context = replace(_context(), svd_file=ContextFact("device.svd", "svd"))
                return json.loads(json.dumps(asdict(context)))
            if method == "svd.correlation_snapshot":
                device = {
                    "name": "chip",
                    "peripherals": {
                        "UART": {
                            "name": "UART",
                            "base_address": 0x20000000,
                            "registers": [{"name": "DATA", "address_offset": 0, "size": 16}],
                        }
                    },
                }
                encoded = json.dumps(
                    device, sort_keys=True, separators=(",", ":"), ensure_ascii=True
                )
                return {
                    "schema_version": 1,
                    "device": device,
                    "sha256": hashlib.sha256(encoded.encode("ascii")).hexdigest(),
                }
            return await super().request(method, params, timeout)

    def engine(image: Any, state: Any, max_steps: Any, metadata: Any) -> dict[str, Any]:
        return {"metadata": metadata}

    monkeypatch.setattr(triton_engine, "execute_dynamic", engine)
    target = TargetWithSvd()
    result = asyncio.run(
        run_dynamic(
            FirmwareImage("image", tmp_path, {}),
            {"mode": "target", "memory": ["0x20000000:2"]},
            target,
            None,
        )
    )
    assert result["result"]["metadata"]["svd"]["matched_registers"][0]["register"] == "DATA"
    assert [name for name, _ in target.requests].count("mi.execute") == 1


@pytest.mark.parametrize("stopped,change_registers", [(False, False), (True, True)])
def test_target_capture_rejects_running_or_changed_state(
    tmp_path: Path, stopped: bool, change_registers: bool
) -> None:
    target = _Target(stopped=stopped, change_registers=change_registers)
    image = FirmwareImage("image", tmp_path, {})
    with pytest.raises(AnalysisError):
        asyncio.run(run_dynamic(image, {"mode": "target"}, target, None))
    assert not (tmp_path / "analysis").exists()


def test_project_metadata_restores_historical_discovery_and_svd(tmp_path: Path) -> None:
    projects = Projects(tmp_path / "projects")
    saved = projects.create("demo", "1", ProjectContext.from_loaded(_loaded(tmp_path), "today"))
    context = _context()
    context = TargetContext(
        context.context_id,
        context.mcu,
        context.revision,
        context.architecture,
        context.debug_transport,
        context.ocd,
        context.core,
        MemoryMapContext((MemoryRegion(0x40000000, 0x40001000, "mmio", "discovery"),), "discovery"),
        context.svd_file,
    )
    save_discovery_context(saved, context)
    svd = tmp_path / "device.svd"
    svd.write_text(
        "<device><name>chip</name><peripherals><peripheral><name>UART</name>"
        "<baseAddress>0x40000000</baseAddress><registers><register><name>DATA</name>"
        "<addressOffset>0</addressOffset><size>32</size></register></registers>"
        "</peripheral></peripherals></device>"
    )
    save_local_svd(saved, svd, hashlib.sha256(svd.read_bytes()).hexdigest())
    restored = projects.load("demo")
    metadata = project_metadata(restored, [(0x40000000, 4)])
    assert metadata["context_id"] == context.context_id
    assert metadata["svd"]["matched_registers"] == [
        {"peripheral": "UART", "register": "DATA", "address": 0x40000000, "bits": 32}
    ]


def test_dynamic_result_is_retained_in_project_firmware(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from silicore_dashboard.analysis import triton_engine

    projects = Projects(tmp_path / "projects")
    saved = projects.create("demo", "1", ProjectContext.from_loaded(_loaded(tmp_path), "today"))
    directory = saved.firmware / "image"
    directory.mkdir()
    image = FirmwareImage("image", directory, {})

    def engine(image: Any, state: Any, max_steps: Any, metadata: Any) -> dict[str, Any]:
        return {"metadata": metadata, "status": "bounded"}

    monkeypatch.setattr(triton_engine, "execute_dynamic", engine)
    names = [*(f"r{i}" for i in range(13)), "sp", "lr", "pc", "xpsr"]
    result = asyncio.run(
        run_dynamic(
            image,
            {"mode": "offline", "registers": [f"{name}=0" for name in names]},
            _Target(),
            saved,
        )
    )
    restored = projects.load("demo")
    path = restored.firmware / "image" / "analysis" / str(result["result_file"])
    assert json.loads(path.read_text())["metadata"]["project"] == "demo"


def test_real_triton_dashboard_command_traces_captured_input(tmp_path: Path) -> None:
    triton = pytest.importorskip("triton")
    if not hasattr(triton, "TritonContext"):
        pytest.skip("Triton binary-analysis library is not installed")
    from silicore_dashboard.analysis.raw_architecture import select_raw_architecture
    from silicore_dashboard.app import SilicoreDashboardApp

    source = tmp_path / "firmware.bin"
    source.write_bytes(struct.pack("<II", 0x20001000, 0x08000009) + b"\x01\x68\x0a\x46")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = workspace.import_image(source, 0x08000000)
    select_raw_architecture(image, "cortex-m", 0x08000009)
    app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
    app._append_output = Mock()
    values = {**{f"r{i}": 0 for i in range(13)}, "sp": 0x20001000, "lr": 0}
    values.update(r0=0x20000000, pc=0x08000008, xpsr=0x01000000)
    registers = " ".join(f"--register {name}={value:#x}" for name, value in values.items())
    outcome = asyncio.run(
        app._execute_firmware_command(
            f"firmware analyze {image.image_id} --dynamic {registers} "
            "--memory 0x20000000:01020304 --max-steps 2"
        )
    )
    assert outcome is not None
    path = image.directory / "analysis" / str(outcome["result_file"])
    result = json.loads(path.read_text())
    assert len(result["trace"]) == 2
    assert result["trace"][0]["tainted"]
    assert result["trace"][1]["tainted"]
    assert outcome["summary"]["tainted_instructions"] == 2
