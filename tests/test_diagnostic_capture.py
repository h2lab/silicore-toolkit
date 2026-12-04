# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Fault decoding consumes only explicitly captured data."""

import pytest
from types import ModuleType

from pyGdbToolkit.diagnostic_capture import CapturedMemory, capture_registers, decode_fault
from pyGdbToolkit.arch import ProbeResult
from pyGdbToolkit.arch.arm.cortex_m import decode_cpuid
from pyGdbToolkit.session import SESSION
from pyGdbToolkit.target_memory import TargetReadError


def _word(address: int, value: int) -> dict[str, object]:
    return {"address": address, "bytes": value.to_bytes(4, "little").hex()}


def test_fault_decode_reports_missing_observations_without_live_access() -> None:
    report = decode_fault(
        [_word(0xE000ED00, 0x410FC240), _word(0xE000ED28, 1 << 9)],
        {},
        None,
        False,
        True,
    )
    assert report["available"] is True
    assert report["target"]["core_name"] == "Cortex-M4"
    overview = report["tables"][0]["rows"]
    assert overview[1]["values"] == ("Active Exception", "Unknown")
    assert overview[2]["values"] == ("Execution Mode", "Unknown")
    assert any(item["address"] == 0xE000ED2C for item in report["missing_memory"])
    assert all(item["address"] != 0x20000000 for item in report["missing_memory"])


def test_fault_capture_preserves_bfar_and_escalation_uncertainty() -> None:
    report = decode_fault(
        [
            _word(0xE000ED00, 0x410FC240),
            _word(0xE000ED24, 1 << 17),
            _word(0xE000ED28, 1 << 9),
            _word(0xE000ED2C, 1 << 30),
            _word(0xE000ED38, 0xDEADBEEF),
        ],
        {},
        None,
        False,
        True,
    )
    assert report["available"] is True
    table = next(table for table in report["tables"] if table["title"].startswith("SCB "))
    rows = {row["values"][0]: row["values"] for row in table["rows"]}
    assert rows["BFAR"][2] == "[INVALID] BFARVALID is clear"
    assert "BFAR valid" not in rows["CFSR"][2]
    assert "BusFault" in rows["SHCSR"][2]
    causes = "\n".join(report["panels"][0]["lines"])
    assert "handler state at the time are not established" in causes
    assert "sticky" in causes


def test_stack_decode_cannot_read_outside_capture() -> None:
    capture = [_word(0xE000ED00, 0x410FC240)]
    registers = {"lr": 0xFFFFFFFD, "ipsr": 3, "psp": 0x20000000}
    without_stack = decode_fault(capture, registers, None, False, True)
    assert all(item["address"] != 0x20000000 for item in without_stack["missing_memory"])
    with_stack = decode_fault(capture, registers, None, True, True)
    assert {"address": 0x20000000, "length": 4} in with_stack["missing_memory"]
    assert any("Cannot read stacked frame" in str(panel) for panel in with_stack["panels"])


def test_unknown_target_is_explicitly_unavailable() -> None:
    report = decode_fault([], {}, None, False, True)
    assert report["available"] is False
    assert report["unavailable_reason"]
    assert report["missing_memory"]


def test_cached_cpuid_is_revalidated_and_conflicting_bytes_are_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = ProbeResult.detected(decode_cpuid(0x410FC240))
    monkeypatch.setattr(SESSION, "context_bound_probe", lambda: (probe, None))
    report = decode_fault(
        [_word(0xE000ED28, 1 << 9)], {}, None, False, True, cached_cpuid=0x410FC240
    )
    assert report["available"] is True
    assert report["target"]["core_name"] == "Cortex-M4"
    assert report["reused_identification"] == {
        "name": "CPUID",
        "value": "0x410FC240",
        "source": "architecture-probe",
    }
    assert not any(item["address"] == 0xE000ED00 for item in report["missing_memory"])
    matching = [{"address": 0xE000ED01, "bytes": "c20f"}]
    assert decode_fault(matching, {}, None, False, True, cached_cpuid=0x410FC240)["available"]
    with pytest.raises(ValueError, match="conflicts"):
        decode_fault(
            [{"address": 0xE000ED01, "bytes": "c30f"}],
            {},
            None,
            False,
            True,
            cached_cpuid=0x410FC240,
        )
    with pytest.raises(ValueError, match="changed or is unavailable"):
        decode_fault([], {}, None, False, True, cached_cpuid=0x410FD210)
    monkeypatch.setattr(SESSION, "context_bound_probe", lambda: (None, "target context changed"))
    with pytest.raises(ValueError, match="target context changed"):
        decode_fault([], {}, None, False, True, cached_cpuid=0x410FC240)


def test_capture_rejects_overlaps_and_incomplete_reads() -> None:
    with pytest.raises(ValueError, match="overlap"):
        CapturedMemory([_word(0x1000, 1), _word(0x1002, 2)], None)
    memory = CapturedMemory([_word(0x1000, 1)], None)
    with pytest.raises(TargetReadError, match="not captured"):
        memory.read_bytes(0x1000, 8)
    assert memory.missing == [{"address": 0x1000, "length": 8}]


def test_register_capture_reads_only_requested_names(fake_gdb: ModuleType) -> None:
    class Frame:
        def __init__(self) -> None:
            self.names: list[str] = []

        def read_register(self, name: str) -> int:
            self.names.append(name)
            if name == "lr":
                raise fake_gdb.error("unavailable")
            return 42

    frame = Frame()
    fake_gdb._frame = frame
    result = capture_registers(["pc", "lr"])
    assert frame.names == ["pc", "lr"]
    assert result["registers"] == [
        {"name": "pc", "value": 42, "unavailable_reason": None},
        {"name": "lr", "value": None, "unavailable_reason": "unavailable"},
    ]
    assert "error" in capture_registers(["pc", "PC"])
    assert frame.names == ["pc", "lr"]
