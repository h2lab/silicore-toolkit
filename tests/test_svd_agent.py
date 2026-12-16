# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded SVD metadata and checked target register reads."""

from dataclasses import replace
import xml.etree.ElementTree as ET

import pytest

import pyGdbToolkit.svd_agent as svd_agent
from pyGdbToolkit.svd import SvdDevice, SvdEnumeratedValue, SvdField, SvdPeripheral, SvdRegister
from pyGdbToolkit.svd import _parse_field
from pyGdbToolkit.svd_agent import correlation_snapshot, inspect_peripheral, read_register


def _device() -> SvdDevice:
    field = SvdField("MODE", "Mode", 0, 4)
    register = SvdRegister("CR", None, "Control", 4, 32, "read-write", None, None, (field,))
    peripheral = SvdPeripheral("GPIOA", "Port", None, 0x48000000, registers=(register,))
    return SvdDevice("Test", None, "", None, 8, 32, 32, 0, 0, (peripheral,))


def test_correlation_snapshot_is_stable_and_includes_register_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    device = _device()
    result = correlation_snapshot(device)
    assert result["schema_version"] == 1
    metadata = result["device"]
    assert isinstance(metadata, dict)
    register = metadata["peripherals"]["GPIOA"]["registers"][0]
    assert register["size"] == 32
    assert register["fields"][0]["name"] == "MODE"
    assert result["sha256"] == correlation_snapshot(device)["sha256"]
    assert result["sha256"] != correlation_snapshot(replace(device, name="Other"))["sha256"]
    with pytest.raises(ValueError, match="no SVD"):
        correlation_snapshot(None)
    duplicate = replace(device, peripherals=(device.peripherals[0], device.peripherals[0]))
    with pytest.raises(ValueError, match="duplicate"):
        correlation_snapshot(duplicate)
    monkeypatch.setattr(svd_agent, "MAX_CORRELATION_SNAPSHOT_BYTES", 1)
    with pytest.raises(ValueError, match="exceeds"):
        correlation_snapshot(device)


def test_correlation_snapshot_request_reports_missing_svd(monkeypatch: pytest.MonkeyPatch) -> None:
    from pyGdbToolkit.cmd_svd import SESSION

    monkeypatch.setattr(SESSION, "device", None)
    assert svd_agent.correlation_snapshot_request() == {"error": "no SVD device is loaded"}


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


def test_read_enumerations_parse_cmsis_numbers_and_ignore_write_values() -> None:
    field = _parse_field(ET.fromstring("""
        <field><name>MODE</name><bitOffset>0</bitOffset><bitWidth>2</bitWidth>
          <enumeratedValues><usage>write</usage>
            <enumeratedValue><name>WRITE</name><value>1</value></enumeratedValue>
          </enumeratedValues>
          <enumeratedValues><usage>read</usage>
            <enumeratedValue><name>INPUT</name><value>0</value></enumeratedValue>
            <enumeratedValue><name>OUTPUT</name><value>0x1</value></enumeratedValue>
            <enumeratedValue><name>ALT</name><value>0b10</value></enumeratedValue>
            <enumeratedValue><name>ANALOG</name><description>Analog</description>
              <value>#11</value></enumeratedValue>
          </enumeratedValues>
        </field>
    """))
    assert field.enumerated_values == (
        SvdEnumeratedValue("INPUT", "", 0),
        SvdEnumeratedValue("OUTPUT", "", 1),
        SvdEnumeratedValue("ALT", "", 2),
        SvdEnumeratedValue("ANALOG", "Analog", 3),
    )
    assert field.enumerated_values_unavailable_reason is None


@pytest.mark.parametrize(
    "definition",
    [
        '<enumeratedValues derivedFrom="other"/>',
        "<enumeratedValues><usage>write</usage></enumeratedValues>",
        "<enumeratedValues><enumeratedValue><value>#1x</value></enumeratedValue></enumeratedValues>",
        "<enumeratedValues><enumeratedValue><isDefault>true</isDefault></enumeratedValue></enumeratedValues>",
        "<enumeratedValues><enumeratedValue><value>4</value></enumeratedValue></enumeratedValues>",
        "<enumeratedValues><enumeratedValue><value>1</value></enumeratedValue>"
        "<enumeratedValue><value>1</value></enumeratedValue></enumeratedValues>",
    ],
)
def test_unsupported_enumerations_are_explicit(definition: str) -> None:
    field = _parse_field(
        ET.fromstring(f"<field><name>MODE</name><bitWidth>2</bitWidth>{definition}</field>")
    )
    assert field.enumerated_values == ()
    assert field.enumerated_values_unavailable_reason


def test_derived_field_does_not_invent_inherited_enumerations() -> None:
    field = _parse_field(
        ET.fromstring('<field derivedFrom="MODE0"><name>MODE1</name><bitWidth>2</bitWidth></field>')
    )
    assert field.enumerated_values == ()
    assert field.enumerated_values_unavailable_reason


def test_write_only_field_does_not_offer_read_interpretation() -> None:
    field = _parse_field(
        ET.fromstring(
            "<field><name>MODE</name><bitWidth>2</bitWidth><access>write-only</access>"
            "<enumeratedValues><enumeratedValue><value>1</value></enumeratedValue>"
            "</enumeratedValues></field>"
        )
    )
    assert field.enumerated_values == ()
    assert field.enumerated_values_unavailable_reason == "field is not readable"


def test_enumerations_are_included_in_fingerprint_before_read() -> None:
    device = _device()
    peripheral = device.peripherals[0]
    register = peripheral.registers[0]
    field = replace(
        register.fields[0], enumerated_values=(SvdEnumeratedValue("OUTPUT", "Output", 2),)
    )
    changed = replace(
        device,
        peripherals=(replace(peripheral, registers=(replace(register, fields=(field,)),)),),
    )
    metadata = inspect_peripheral(changed, "GPIOA", ["CR"], True)
    assert metadata["registers"][0]["fields"][0]["enumerated_values"] == [  # type: ignore[index]
        {"name": "OUTPUT", "description": "Output", "value": 2}
    ]
    assert (
        metadata["fingerprint"] != inspect_peripheral(device, "GPIOA", ["CR"], True)["fingerprint"]
    )
    memory = _Memory()
    fingerprint = metadata["fingerprint"]
    assert isinstance(fingerprint, str)
    with pytest.raises(ValueError, match="changed"):
        read_register(device, memory, "GPIOA", ["CR"], True, fingerprint, "CR", 0x48000004, 4)
    assert memory.calls == []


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
