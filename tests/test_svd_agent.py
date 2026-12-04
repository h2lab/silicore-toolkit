# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded SVD metadata and checked target register reads."""

from dataclasses import replace

import pytest

from pyGdbToolkit.svd import SvdDevice, SvdField, SvdPeripheral, SvdRegister
from pyGdbToolkit.svd_agent import inspect_peripheral, read_register


def _device() -> SvdDevice:
    field = SvdField("MODE", "Mode", 0, 4)
    register = SvdRegister("CR", None, "Control", 4, 32, "read-write", None, None, (field,))
    peripheral = SvdPeripheral("GPIOA", "Port", None, 0x48000000, registers=(register,))
    return SvdDevice("Test", None, "", None, 8, 32, 32, 0, 0, (peripheral,))


class _Memory:
    def __init__(self) -> None:
        self.calls: list[tuple[int, int]] = []

    def read_bytes(self, address: int, size: int) -> bytes:
        self.calls.append((address, size))
        return bytes.fromhex("12345678")

    def read_uint16(self, address: int) -> int:
        raise AssertionError("unexpected integer read")

    def read_uint32(self, address: int) -> int:
        raise AssertionError("unexpected integer read")


def test_svd_selection_is_bounded_and_rejects_missing_or_ambiguous_names() -> None:
    device = _device()
    result = inspect_peripheral(device, "gpioa", ["cr"], True)
    assert result["base_address"] == 0x48000000
    assert result["registers"][0]["fields"][0]["bit_width"] == 4  # type: ignore[index]
    with pytest.raises(ValueError, match="no SVD"):
        inspect_peripheral(None, "GPIOA", None, True)
    with pytest.raises(ValueError, match="not found"):
        inspect_peripheral(device, "GPIOA", ["missing"], True)
    with pytest.raises(ValueError, match="duplicate"):
        inspect_peripheral(device, "GPIOA", ["CR", "cr"], True)
    with pytest.raises(ValueError, match="between"):
        inspect_peripheral(device, "GPIOA", ["CR"] * 17, True)
    peripheral = device.peripherals[0]
    registers = tuple(replace(peripheral.registers[0], name=f"CR{i}") for i in range(20))
    many = replace(device, peripherals=(replace(peripheral, registers=registers),))
    page = inspect_peripheral(many, "GPIOA", None, True)
    assert page["total_registers"] == 20
    assert page["truncated"] is True
    assert isinstance(page["registers"], list) and len(page["registers"]) == 16


def test_invalid_fields_do_not_cause_a_target_read() -> None:
    device = _device()
    peripheral = device.peripherals[0]
    register = replace(peripheral.registers[0], fields=(SvdField("BAD", "", 31, 2),))
    device = replace(device, peripherals=(replace(peripheral, registers=(register,)),))
    fingerprint = inspect_peripheral(device, "GPIOA", ["CR"], True)["fingerprint"]
    assert isinstance(fingerprint, str)
    memory = _Memory()
    with pytest.raises(ValueError, match="field bounds"):
        read_register(device, memory, "GPIOA", ["CR"], True, fingerprint, "CR", 0x48000004, 4)
    assert memory.calls == []


def test_checked_read_decodes_both_byte_orders_and_rejects_stale_svd() -> None:
    device = _device()
    metadata = inspect_peripheral(device, "GPIOA", ["CR"], True)
    fingerprint = metadata["fingerprint"]
    assert isinstance(fingerprint, str)
    memory = _Memory()
    result = read_register(device, memory, "GPIOA", ["CR"], True, fingerprint, "CR", 0x48000004, 4)
    assert result["bytes"] == "12345678"
    assert result["fields"] == [{"name": "MODE", "little_endian": 2, "big_endian": 8}]
    assert memory.calls == [(0x48000004, 4)]
    changed = replace(device, name="Reloaded")
    with pytest.raises(ValueError, match="changed"):
        read_register(changed, memory, "GPIOA", ["CR"], True, fingerprint, "CR", 0x48000004, 4)
    with pytest.raises(ValueError, match="invalid"):
        read_register(device, memory, "GPIOA", ["CR"], True, fingerprint, "CR", 0x48000008, 4)
    assert memory.calls == [(0x48000004, 4)]


@pytest.mark.parametrize(
    ("size", "access", "offset"),
    [(24, "read-write", 4), (32, "write-only", 4), (32, "read-write", 3)],
)
def test_invalid_registers_cannot_reach_target_memory(
    size: int, access: str | None, offset: int
) -> None:
    device = _device()
    peripheral = device.peripherals[0]
    register = replace(peripheral.registers[0], size=size, access=access, address_offset=offset)
    device = replace(device, peripherals=(replace(peripheral, registers=(register,)),))
    fingerprint = inspect_peripheral(device, "GPIOA", ["CR"], True)["fingerprint"]
    assert isinstance(fingerprint, str)
    memory = _Memory()
    with pytest.raises(ValueError, match="invalid"):
        read_register(
            device, memory, "GPIOA", ["CR"], True, fingerprint, "CR", 0x48000000 + offset, 4
        )
    assert memory.calls == []
