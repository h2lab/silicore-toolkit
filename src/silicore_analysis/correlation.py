# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Correlate provider-resolved firmware references with normalized SVD data."""

from bisect import bisect_right
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from .model import FirmwareAnalysis

_Operation = Literal["read", "write", "read_write", "unknown"]
_Confidence = Literal["high", "medium", "low"]


class CorrelationError(ValueError):
    """An SVD document cannot be used for address correlation."""


@dataclass(frozen=True)
class SvdField:
    """Field metadata attached to a matched SVD register."""

    name: str
    bit_offset: int
    bit_width: int
    access: str | None


@dataclass(frozen=True)
class MmioAccess:
    """One static memory reference associated with an SVD register."""

    instruction_address: int
    address: int
    operation: _Operation
    reference_kind: str
    peripheral_name: str
    register_name: str
    register_address: int
    register_offset: int
    field_candidates: tuple[SvdField, ...]
    confidence: _Confidence
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class FunctionHardwareProfile:
    """SVD-correlated accesses observed in one function."""

    function_start: int
    function_name: str
    accesses: tuple[MmioAccess, ...]


@dataclass(frozen=True)
class UnmatchedMemoryReference:
    """A provider reference that did not map to a declared SVD register."""

    function_start: int
    function_name: str
    instruction_address: int
    address: int
    reference_kind: str
    reason: str


@dataclass(frozen=True)
class FirmwareHardwareProfile:
    """Versioned, static per-function SVD correlation results."""

    schema_version: int
    image_id: str
    sha256: str
    provider: str
    svd_device: str
    functions: tuple[FunctionHardwareProfile, ...]
    unmatched_references: tuple[UnmatchedMemoryReference, ...]


@dataclass(frozen=True)
class _RegisterSpan:
    start: int
    end: int
    peripheral_name: str
    register_name: str
    fields: tuple[SvdField, ...]


def _mapping(value: object, path: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise CorrelationError(f"{path} must be a mapping with string keys")
    return value


def _integer(value: object, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CorrelationError(f"{path} must be a non-negative integer")
    return value


def _string(value: object, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CorrelationError(f"{path} must be a non-empty string")
    return value


def _field_candidates(
    register: Mapping[str, object], path: str, register_size: int
) -> tuple[SvdField, ...]:
    values = register.get("fields")
    if not isinstance(values, list):
        raise CorrelationError(f"{path}.fields must be an array")
    fields: list[SvdField] = []
    for index, value in enumerate(values):
        field_path = f"{path}.fields[{index}]"
        field = _mapping(value, field_path)
        name = _string(field.get("name"), f"{field_path}.name")
        bit_offset = _integer(field.get("bit_offset"), f"{field_path}.bit_offset")
        bit_width = _integer(field.get("bit_width"), f"{field_path}.bit_width")
        if bit_width == 0 or bit_offset + bit_width > register_size:
            raise CorrelationError(f"{field_path} does not fit within its register")
        access = field.get("access")
        if access is not None and not isinstance(access, str):
            raise CorrelationError(f"{field_path}.access must be a string or null")
        fields.append(SvdField(name, bit_offset, bit_width, access))
    return tuple(fields)


def _register_spans(
    svd_device: Mapping[str, object],
) -> tuple[str, list[_RegisterSpan]]:
    device_name = _string(svd_device.get("name"), "svd.name")
    address_unit_bits = _integer(svd_device.get("address_unit_bits"), "svd.address_unit_bits")
    if address_unit_bits != 8:
        raise CorrelationError("SVD correlation currently requires 8-bit addressable units")
    peripherals = _mapping(svd_device.get("peripherals"), "svd.peripherals")
    spans: list[_RegisterSpan] = []
    for peripheral_key, value in peripherals.items():
        path = f"svd.peripherals.{peripheral_key}"
        peripheral = _mapping(value, path)
        peripheral_name = _string(peripheral.get("name"), f"{path}.name")
        base_address = _integer(peripheral.get("base_address"), f"{path}.base_address")
        registers = peripheral.get("registers")
        if not isinstance(registers, list):
            raise CorrelationError(f"{path}.registers must be an array")
        for index, value in enumerate(registers):
            register_path = f"{path}.registers[{index}]"
            register = _mapping(value, register_path)
            register_name = _string(register.get("name"), f"{register_path}.name")
            offset = _integer(register.get("address_offset"), f"{register_path}.address_offset")
            size_bits = _integer(register.get("size"), f"{register_path}.size")
            if size_bits == 0:
                raise CorrelationError(f"{register_path}.size must be greater than zero")
            start = base_address + offset
            end = start + (size_bits + 7) // 8
            if end > 1 << 64:
                raise CorrelationError(f"{register_path} exceeds the 64-bit address space")
            spans.append(
                _RegisterSpan(
                    start,
                    end,
                    peripheral_name,
                    register_name,
                    _field_candidates(register, register_path, size_bits),
                )
            )
    spans.sort(key=lambda span: (span.start, span.end, span.peripheral_name, span.register_name))
    return device_name, spans


def _operation(kind: str) -> _Operation:
    normalized = kind.casefold().replace("-", "_").replace("/", "_")
    has_read = "read" in normalized
    has_write = "write" in normalized
    if has_read and has_write:
        return "read_write"
    if has_read:
        return "read"
    if has_write:
        return "write"
    return "unknown"


def correlate_mmio(
    analysis: FirmwareAnalysis, svd_device: Mapping[str, object]
) -> FirmwareHardwareProfile:
    """Associate provider-resolved memory references with SVD registers.

    Parameters
    ----------
    analysis : FirmwareAnalysis
        Imported provider-neutral analysis. References may target addresses
        reconstructed by the provider from indirect instruction operands.
    svd_device : Mapping[str, object]
        SVD device dictionary, normally returned by ``SvdDevice.to_dict()``.

    Returns
    -------
    FirmwareHardwareProfile
        Per-function static references, SVD register/field candidates and
        unresolved references, all tied to their source evidence.

    Raises
    ------
    CorrelationError
        If SVD metadata is malformed or uses unsupported address units.
    """
    svd_name, spans = _register_spans(svd_device)
    starts = [span.start for span in spans]
    max_ends: list[int] = []
    for span in spans:
        max_ends.append(max(span.end, max_ends[-1] if max_ends else span.end))

    profiles: list[FunctionHardwareProfile] = []
    unmatched: list[UnmatchedMemoryReference] = []
    for function in analysis.functions:
        accesses: list[MmioAccess] = []
        for reference in function.memory_references:
            index = bisect_right(starts, reference.target) - 1
            candidates: list[_RegisterSpan] = []
            while index >= 0 and max_ends[index] > reference.target:
                span = spans[index]
                if span.start <= reference.target < span.end:
                    candidates.append(span)
                index -= 1
            if not candidates:
                unmatched.append(
                    UnmatchedMemoryReference(
                        function.start,
                        function.name,
                        reference.source,
                        reference.target,
                        reference.kind,
                        "no SVD register covers the referenced address",
                    )
                )
                continue
            candidates.sort(key=lambda span: (span.start, span.peripheral_name, span.register_name))
            for candidate in candidates:
                confidence: _Confidence
                if len(candidates) > 1:
                    confidence = "low"
                elif candidate.start == reference.target:
                    confidence = "high"
                else:
                    confidence = "medium"
                evidence = (
                    f"provider memory reference {reference.kind!r} from "
                    f"0x{reference.source:x} to 0x{reference.target:x}",
                    f"SVD register {candidate.peripheral_name}.{candidate.register_name} "
                    f"spans 0x{candidate.start:x}-0x{candidate.end - 1:x}",
                )
                accesses.append(
                    MmioAccess(
                        instruction_address=reference.source,
                        address=reference.target,
                        operation=_operation(reference.kind),
                        reference_kind=reference.kind,
                        peripheral_name=candidate.peripheral_name,
                        register_name=candidate.register_name,
                        register_address=candidate.start,
                        register_offset=reference.target - candidate.start,
                        field_candidates=candidate.fields,
                        confidence=confidence,
                        evidence=evidence,
                    )
                )
        profiles.append(FunctionHardwareProfile(function.start, function.name, tuple(accesses)))
    return FirmwareHardwareProfile(
        schema_version=1,
        image_id=analysis.image_id,
        sha256=analysis.sha256,
        provider=analysis.provider,
        svd_device=svd_name,
        functions=tuple(profiles),
        unmatched_references=tuple(unmatched),
    )
