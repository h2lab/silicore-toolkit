# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Tests for endpoint-qualified, bounded Flash acquisition."""

import base64

import pytest

import pyGdbToolkit.firmware_dump as firmware_dump
from pyGdbToolkit.arch.memmap import MemoryRegion
from pyGdbToolkit.arch.base import ProbeResult
from pyGdbToolkit.arch.arm.cortex_m import decode_cpuid
from pyGdbToolkit.target_memory import TargetReadError


class FakeMemory:
    """Expose one byte range and optionally fail selected accesses."""

    def __init__(self, start: int, content: bytes, unreadable: set[int] | None = None) -> None:
        self.start = start
        self.content = content
        self.unreadable = unreadable or set()

    def read_bytes(self, address: int, size: int) -> bytes:
        if address in self.unreadable:
            raise TargetReadError(address, size, "simulated read failure")
        offset = address - self.start
        result = self.content[offset : offset + size]
        if offset < 0 or len(result) != size:
            raise TargetReadError(address, size, "outside simulated memory")
        return result


def _install_snapshot(
    monkeypatch: pytest.MonkeyPatch,
    regions: list[MemoryRegion],
    memory: FakeMemory,
) -> None:
    monkeypatch.setattr(firmware_dump, "require_stopped_target", lambda: None)
    monkeypatch.setattr(
        firmware_dump, "gdb_memory_context", lambda: {"architecture": "armv7-m", "thread": 1}
    )
    monkeypatch.setattr(firmware_dump, "gdb_byte_order", lambda: "little")
    monkeypatch.setattr(firmware_dump.SESSION, "context_bound_probe", lambda: (None, "no probe"))
    monkeypatch.setattr(firmware_dump, "remote_memory_map", lambda execute: regions)
    monkeypatch.setattr(firmware_dump, "TargetMemoryReader", lambda: memory)


def test_candidates_are_limited_to_readable_server_flash_and_exclude_mmio(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flash = MemoryRegion(0x1000, 0x1008, "flash", "gdb-server", name="FLASH", probe_allowed=True)
    overlap = MemoryRegion(0x1004, 0x1006, "registers", "svd")
    ram = MemoryRegion(0x2000, 0x2008, "ram", "gdb-server", probe_allowed=True)
    _install_snapshot(monkeypatch, [flash, overlap, ram], FakeMemory(0x1000, b"firmware"))

    result = firmware_dump.firmware_dump_candidates_request()

    assert result["schema_version"] == 1
    assert result["target"]["gdb_byte_order"] == {
        "value": "little",
        "source": "gdb",
        "unavailable_reason": None,
    }
    assert result["target"]["architecture_variant"]["unavailable_reason"] == "no probe"
    assert result["regions"] == [
        {
            "index": 0,
            "start": 0x1000,
            "end": 0x1008,
            "kind": "flash",
            "source": "gdb-server",
            "name": "FLASH",
            "qualified": False,
            "qualification": "region overlaps another declared memory or SVD register range",
        }
    ]


def test_qualified_flash_can_be_read_only_in_bounded_exact_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flash = MemoryRegion(
        0x08000000,
        0x08000008,
        "flash",
        "gdb-server",
        name="FLASH",
        probe_allowed=True,
    )
    memory = FakeMemory(0x08000000, b"firmware")
    _install_snapshot(monkeypatch, [flash], memory)
    candidates = firmware_dump.firmware_dump_candidates_request()
    token = candidates["context_token"]
    assert isinstance(token, str)
    assert candidates["regions"][0]["qualified"] is True

    result = firmware_dump.firmware_dump_read_request(token, 0, 2, 4)

    assert result == {
        "schema_version": 1,
        "status": "readable",
        "address": 0x08000002,
        "size": 4,
        "content": base64.b64encode(b"rmwa").decode("ascii"),
    }


def test_snapshot_retains_bound_probe_variant_without_a_new_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flash = MemoryRegion(0x1000, 0x1008, "flash", "gdb-server", probe_allowed=True)
    _install_snapshot(monkeypatch, [flash], FakeMemory(0x1000, b"firmware"))
    probe = ProbeResult.detected(decode_cpuid(0x410FC240))
    monkeypatch.setattr(firmware_dump.SESSION, "context_bound_probe", lambda: (probe, None))

    result = firmware_dump.firmware_dump_candidates_request()

    assert result["target"]["architecture_variant"] == {
        "value": "Armv7E-M",
        "source": "architecture-probe",
        "unavailable_reason": None,
    }


def test_byte_order_failure_is_recorded_and_changes_invalidate_capture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flash = MemoryRegion(0x1000, 0x1008, "flash", "gdb-server", probe_allowed=True)
    _install_snapshot(monkeypatch, [flash], FakeMemory(0x1000, b"firmware"))

    def unavailable() -> str:
        raise ValueError("unrecognized endian")

    monkeypatch.setattr(firmware_dump, "gdb_byte_order", unavailable)
    candidates = firmware_dump.firmware_dump_candidates_request()
    assert candidates["target"]["gdb_byte_order"]["value"] is None
    assert "unrecognized endian" in candidates["target"]["gdb_byte_order"]["unavailable_reason"]

    monkeypatch.setattr(firmware_dump, "gdb_byte_order", lambda: "little")
    with pytest.raises(ValueError, match="context or memory map changed"):
        firmware_dump.firmware_dump_read_request(candidates["context_token"], 0, 0, 1)


def test_failed_block_is_explicit_and_never_encoded_as_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flash = MemoryRegion(0x08000000, 0x08000008, "flash", "gdb-server", probe_allowed=True)
    _install_snapshot(monkeypatch, [flash], FakeMemory(0x08000000, b"firmware", {0x08000002}))
    token = firmware_dump.firmware_dump_candidates_request()["context_token"]

    result = firmware_dump.firmware_dump_read_request(token, 0, 2, 2)

    assert result["status"] == "unreadable"
    assert result["address"] == 0x08000002
    assert "simulated read failure" in result["error"]
    assert "content" not in result


def test_read_rejects_stale_context_and_out_of_range_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flash = MemoryRegion(0x08000000, 0x08000008, "flash", "gdb-server", probe_allowed=True)
    memory = FakeMemory(0x08000000, b"firmware")
    _install_snapshot(monkeypatch, [flash], memory)
    token = firmware_dump.firmware_dump_candidates_request()["context_token"]

    monkeypatch.setattr(
        firmware_dump, "gdb_memory_context", lambda: {"architecture": "armv7-m", "thread": 2}
    )
    with pytest.raises(ValueError, match="context or memory map changed"):
        firmware_dump.firmware_dump_read_request(token, 0, 0, 1)

    _install_snapshot(monkeypatch, [flash], memory)
    token = firmware_dump.firmware_dump_candidates_request()["context_token"]
    with pytest.raises(ValueError, match="exceeds the Flash region"):
        firmware_dump.firmware_dump_read_request(token, 0, 7, 2)


@pytest.mark.parametrize(
    "region_index,offset,size",
    [(True, 0, 1), (0, True, 1), (0, 0, True), (0, 0, 1024 * 1024 + 1)],
)
def test_read_rejects_invalid_block_arguments(
    monkeypatch: pytest.MonkeyPatch, region_index: object, offset: object, size: object
) -> None:
    flash = MemoryRegion(0x08000000, 0x08000008, "flash", "gdb-server", probe_allowed=True)
    _install_snapshot(monkeypatch, [flash], FakeMemory(0x08000000, b"firmware"))
    token = firmware_dump.firmware_dump_candidates_request()["context_token"]
    with pytest.raises(ValueError):
        firmware_dump.firmware_dump_read_request(
            token, region_index, offset, size  # type: ignore[arg-type]
        )
