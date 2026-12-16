# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded SVD metadata and checked register reads for agent inspection."""

import hashlib
import json

from .svd import SvdDevice, SvdField, SvdRegister
from .target_memory import TargetMemory, TargetMemoryReader, TargetReadError

MAX_REGISTERS = 16
MAX_FIELDS = 64
MAX_METADATA_BYTES = 48 * 1024
MAX_CORRELATION_SNAPSHOT_BYTES = 4 * 1024 * 1024


def correlation_snapshot(device: SvdDevice | None) -> dict[str, object]:
    """Capture bounded SVD register metadata without reading target memory.

    Raises
    ------
    ValueError
        If no SVD is loaded, names are ambiguous, or the snapshot is too large.
    """
    if device is None:
        raise ValueError("no SVD device is loaded")
    peripherals: dict[str, object] = {}
    for peripheral in device.peripherals:
        if peripheral.name in peripherals:
            raise ValueError(f"duplicate SVD peripheral name: {peripheral.name}")
        peripherals[peripheral.name] = {
            "name": peripheral.name,
            "base_address": peripheral.base_address,
            "registers": [
                {
                    "name": register.name,
                    "address_offset": register.address_offset,
                    "size": register.size,
                    "fields": [
                        {
                            "name": field.name,
                            "bit_offset": field.bit_offset,
                            "bit_width": field.bit_width,
                            "access": field.access,
                        }
                        for field in register.fields
                    ],
                }
                for register in peripheral.registers
            ],
        }
    metadata: dict[str, object] = {
        "name": device.name,
        "address_unit_bits": device.address_unit_bits,
        "peripherals": peripherals,
    }
    encoded = json.dumps(metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )
    if len(encoded) > MAX_CORRELATION_SNAPSHOT_BYTES:
        raise ValueError("SVD correlation snapshot exceeds the 4 MiB limit")
    return {"schema_version": 1, "device": metadata, "sha256": hashlib.sha256(encoded).hexdigest()}


def correlation_snapshot_request() -> dict[str, object]:
    """Capture the SVD currently loaded in the GDB session."""
    from .cmd_svd import SESSION

    try:
        return correlation_snapshot(SESSION.device)
    except ValueError as error:
        return {"error": str(error)}


def _describe_field(field: SvdField) -> dict[str, object]:
    result: dict[str, object] = {
        "name": field.name,
        "description": field.description,
        "bit_offset": field.bit_offset,
        "bit_width": field.bit_width,
        "access": field.access,
    }
    if field.enumerated_values_unavailable_reason is not None:
        result["enumerated_values_unavailable_reason"] = field.enumerated_values_unavailable_reason
    elif field.enumerated_values:
        result["enumerated_values"] = [
            {"name": item.name, "description": item.description, "value": item.value}
            for item in field.enumerated_values
        ]
    return result


def inspect_peripheral(
    device: SvdDevice | None,
    peripheral: str,
    registers: list[str] | None,
    include_fields: bool,
) -> dict[str, object]:
    """Return bounded SVD metadata without accessing target memory.

    Raises
    ------
    ValueError
        If the SVD, selection or metadata cannot be represented safely.
    """
    if device is None:
        raise ValueError("no SVD device is loaded")
    matches = [p for p in device.peripherals if p.name.casefold() == peripheral.casefold()]
    if len(matches) != 1:
        raise ValueError(f"SVD peripheral not found or ambiguous: {peripheral}")
    selected = matches[0]
    if registers is None:
        chosen = list(selected.registers[:MAX_REGISTERS])
    else:
        if not registers or len(registers) > MAX_REGISTERS:
            raise ValueError(f"select between 1 and {MAX_REGISTERS} registers")
        if len({name.casefold() for name in registers}) != len(registers):
            raise ValueError("register selection contains duplicate names")
        chosen = []
        for name in registers:
            found = [r for r in selected.registers if r.name.casefold() == name.casefold()]
            if len(found) != 1:
                raise ValueError(f"SVD register not found or ambiguous: {name}")
            chosen.append(found[0])

    def describe(register: SvdRegister) -> dict[str, object]:
        if include_fields and len(register.fields) > MAX_FIELDS:
            raise ValueError(f"too many SVD fields in register {register.name}")
        return {
            "name": register.name,
            "description": register.description,
            "address_offset": register.address_offset,
            "size": register.size,
            "access": register.access,
            "fields": (
                [_describe_field(field) for field in register.fields] if include_fields else []
            ),
        }

    metadata: dict[str, object] = {
        "device": device.name,
        "address_unit_bits": device.address_unit_bits,
        "peripheral": selected.name,
        "base_address": selected.base_address,
        "registers": [describe(register) for register in chosen],
        "total_registers": len(selected.registers),
        "truncated": registers is None and len(selected.registers) > len(chosen),
        "fields_included": include_fields,
    }
    encoded = json.dumps(metadata, sort_keys=True, ensure_ascii=True).encode("ascii")
    if len(encoded) > MAX_METADATA_BYTES:
        raise ValueError(
            "SVD metadata exceeds the size limit; select fewer registers or omit fields"
        )
    return {**metadata, "fingerprint": hashlib.sha256(encoded).hexdigest()}


def read_register(
    device: SvdDevice | None,
    memory: TargetMemory,
    peripheral: str,
    registers: list[str],
    include_fields: bool,
    fingerprint: str,
    register: str,
    address: int,
    length: int,
) -> dict[str, object]:
    """Verify the prepared SVD snapshot and read one exact register byte range.

    Raises
    ------
    ValueError
        If the SVD changed or the requested range is not a readable register.
    TargetReadError
        If the target read fails or returns an incomplete range.
    """
    metadata = inspect_peripheral(device, peripheral, registers, include_fields)
    if metadata["fingerprint"] != fingerprint:
        raise ValueError("SVD metadata changed; a fresh plan is required")
    entries = metadata["registers"]
    assert isinstance(entries, list)
    found = [entry for entry in entries if entry["name"].casefold() == register.casefold()]
    if len(found) != 1:
        raise ValueError("register is not in the prepared selection")
    entry = found[0]
    size = entry["size"]
    base = metadata["base_address"]
    offset = entry["address_offset"]
    if (
        metadata["address_unit_bits"] != 8
        or not isinstance(size, int)
        or isinstance(size, bool)
        or size not in (8, 16, 32, 64)
        or not isinstance(base, int)
        or isinstance(base, bool)
        or not isinstance(offset, int)
        or isinstance(offset, bool)
        or base < 0
        or offset < 0
        or address != base + offset
        or length != size // 8
        or address + length > 2**64
        or address % length
        or entry["access"] not in (None, "read-only", "read-write", "read-writeOnce")
    ):
        raise ValueError("invalid register address, size or access for an SVD read")
    fields = entry["fields"]
    assert isinstance(fields, list)
    if any(
        field["bit_offset"] < 0
        or field["bit_width"] <= 0
        or field["bit_offset"] + field["bit_width"] > size
        for field in fields
    ):
        raise ValueError("SVD register has invalid field bounds")
    data = memory.read_bytes(address, length)
    little = int.from_bytes(data, "little")
    big = int.from_bytes(data, "big")
    return {
        "address": address,
        "length": length,
        "bytes": data.hex(),
        "little_endian": little,
        "big_endian": big,
        "fields": [
            {
                "name": field["name"],
                "little_endian": (little >> field["bit_offset"]) & ((1 << field["bit_width"]) - 1),
                "big_endian": (big >> field["bit_offset"]) & ((1 << field["bit_width"]) - 1),
            }
            for field in fields
        ],
    }


def inspect_request(
    peripheral: str, registers: list[str] | None, include_fields: bool
) -> dict[str, object]:
    """Resolve an inspection request against the currently loaded GDB session."""
    from .cmd_svd import SESSION

    try:
        return inspect_peripheral(SESSION.device, peripheral, registers, include_fields)
    except ValueError as error:
        return {"error": str(error)}


def read_request(
    peripheral: str,
    registers: list[str],
    include_fields: bool,
    fingerprint: str,
    register: str,
    address: int,
    length: int,
) -> dict[str, object]:
    """Verify and perform one read in the same serialized GDB command."""
    from .cmd_svd import SESSION

    try:
        return read_register(
            SESSION.device,
            TargetMemoryReader(),
            peripheral,
            registers,
            include_fields,
            fingerprint,
            register,
            address,
            length,
        )
    except (ValueError, TargetReadError) as error:
        return {"error": str(error), "outcome": "unknown"}
