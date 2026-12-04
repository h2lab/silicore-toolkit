# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Fault diagnostics over explicitly captured data, without live target access."""

from dataclasses import asdict
import re
from typing import Any

import gdb

from .arch import DEFAULT_DIAGNOSTIC_RUNTIME, DiagnosticRuntimeAccess, DiagnosticServiceName
from .session import SESSION
from .target_memory import TargetReadError

MAX_CAPTURE_BYTES = 4096
MAX_CAPTURE_RANGES = 16
MAX_CAPTURE_REGISTERS = 32
_REGISTER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")


def capture_registers(names: list[str]) -> dict[str, Any]:
    """Read only the explicitly named GDB registers.

    Returns unavailable register values with their GDB errors; no memory
    reads or architecture probes are performed.
    """
    if (
        not names
        or len(names) > MAX_CAPTURE_REGISTERS
        or any(
            not isinstance(name, str) or _REGISTER_NAME.fullmatch(name) is None for name in names
        )
        or len({name.casefold() for name in names}) != len(names)
    ):
        return {"error": "invalid register selection"}
    try:
        frame = gdb.selected_frame()
    except gdb.error as error:
        return {"error": f"selected GDB frame is unavailable: {error}"}
    registers: list[dict[str, Any]] = []
    for name in names:
        try:
            value = int(frame.read_register(name))
            if not -(2**64) <= value < 2**64:
                raise ValueError("register value exceeds 64 bits")
        except (gdb.error, TypeError, ValueError) as error:
            registers.append({"name": name, "value": None, "unavailable_reason": str(error)})
        else:
            registers.append({"name": name, "value": value, "unavailable_reason": None})
    return {"registers": registers}


class CapturedMemory:
    """Read only bytes in a bounded capture; report every missing range."""

    def __init__(self, ranges: list[dict[str, Any]], architecture: str | None) -> None:
        self.architecture_name = architecture
        self._bytes: dict[int, int] = {}
        self.missing: list[dict[str, int]] = []
        if not isinstance(ranges, list) or len(ranges) > MAX_CAPTURE_RANGES:
            raise ValueError("invalid captured memory ranges")
        for item in ranges:
            if not isinstance(item, dict) or set(item) != {"address", "bytes"}:
                raise ValueError("invalid captured memory range")
            address, encoded = item["address"], item["bytes"]
            if (
                isinstance(address, bool)
                or not isinstance(address, int)
                or not 0 <= address < 2**64
                or not isinstance(encoded, str)
                or not encoded
                or len(encoded) > MAX_CAPTURE_BYTES * 2
                or re.fullmatch(r"(?:[0-9a-f]{2})+", encoded) is None
            ):
                raise ValueError("invalid captured memory range")
            data = bytes.fromhex(encoded)
            if address + len(data) > 2**64 or len(self._bytes) + len(data) > MAX_CAPTURE_BYTES:
                raise ValueError("captured memory exceeds its bounds")
            for index, value in enumerate(data):
                position = address + index
                if position in self._bytes:
                    raise ValueError("captured memory ranges overlap")
                self._bytes[position] = value

    def read_bytes(self, address: int, size: int) -> bytes:
        """Return captured bytes or report that the requested range was not captured."""
        if address < 0 or size <= 0 or size > MAX_CAPTURE_BYTES or address + size > 2**64:
            raise ValueError("invalid captured-memory read")
        if any(position not in self._bytes for position in range(address, address + size)):
            self.missing.append({"address": address, "length": size})
            raise TargetReadError(address, size, "range was not captured")
        return bytes(self._bytes[position] for position in range(address, address + size))

    def add_cached_identification(self, address: int, data: bytes) -> None:
        """Add cached identity bytes, rejecting disagreement with captured bytes."""
        for index, value in enumerate(data):
            position = address + index
            if position in self._bytes and self._bytes[position] != value:
                raise ValueError("captured CPUID conflicts with cached architecture probe")
        for index, value in enumerate(data):
            self._bytes[address + index] = value

    def read_uint16(self, address: int) -> int:
        """Decode a captured little-endian 16-bit value."""
        return int.from_bytes(self.read_bytes(address, 2), "little")

    def read_uint32(self, address: int) -> int:
        """Decode a captured little-endian 32-bit value."""
        return int.from_bytes(self.read_bytes(address, 4), "little")


class CapturedRegisters:
    """Resolve named registers from the supplied capture only."""

    def __init__(self, registers: dict[str, int]) -> None:
        if (
            not isinstance(registers, dict)
            or len(registers) > MAX_CAPTURE_REGISTERS
            or any(
                not isinstance(name, str)
                or _REGISTER_NAME.fullmatch(name) is None
                or isinstance(value, bool)
                or not isinstance(value, int)
                or not -(2**64) <= value < 2**64
                for name, value in registers.items()
            )
            or len({name.casefold() for name in registers}) != len(registers)
        ):
            raise ValueError("invalid captured register values")
        self._registers = {name.casefold(): value for name, value in registers.items()}
        self.missing: list[list[str]] = []

    def read_first(self, names: tuple[str, ...]) -> int | None:
        """Return the first captured name or record the unavailable alternatives."""
        for name in names:
            value = self._registers.get(name.casefold())
            if value is not None:
                return value
        self.missing.append(list(names))
        return None


def decode_fault(
    memory: list[dict[str, Any]],
    registers: dict[str, int],
    architecture: str | None,
    include_stack: bool,
    include_decoded_info: bool,
    cached_cpuid: int | None = None,
) -> dict[str, Any]:
    """Run the fault service from captured observations and optional cached CPUID.

    Raises
    ------
    ValueError
        If the capture is malformed or exceeds its bounds.
    """
    if (
        architecture is not None
        and (not isinstance(architecture, str) or len(architecture) > 128)
        or not isinstance(include_stack, bool)
        or not isinstance(include_decoded_info, bool)
    ):
        raise ValueError("invalid fault-decoding options")
    reader = CapturedMemory(memory, architecture)
    register_reader = CapturedRegisters(registers)
    if cached_cpuid is not None:
        if (
            isinstance(cached_cpuid, bool)
            or not isinstance(cached_cpuid, int)
            or not (0 <= cached_cpuid < 2**32)
        ):
            raise ValueError("invalid cached CPUID")
        probe, reason = SESSION.context_bound_probe()
        target = probe.target if probe is not None else None
        if target is None:
            raise ValueError(f"cached CPUID unavailable: {reason or 'target not identified'}")
        identities = [
            (address, data)
            for name, address, data in target.identification_memory
            if name == "CPUID"
        ]
        if (
            len(identities) != 1
            or len(identities[0][1]) != 4
            or int.from_bytes(identities[0][1], "little") != cached_cpuid
            or ("CPUID", cached_cpuid) not in target.identification_registers
        ):
            raise ValueError("cached CPUID changed or is unavailable for the current target")
        reader.add_cached_identification(*identities[0])
    result = DEFAULT_DIAGNOSTIC_RUNTIME.diagnose(
        reader,
        DiagnosticServiceName.FAULT_ANALYSIS,
        DiagnosticRuntimeAccess(registers=register_reader, include_stack=include_stack),
    )
    output: dict[str, Any] = {
        "available": result.report is not None,
        "unavailable_reason": result.unavailable_reason,
        "missing_memory": reader.missing,
        "missing_registers": register_reader.missing,
        "input_byte_order": "little",
    }
    if cached_cpuid is not None:
        output["reused_identification"] = {
            "name": "CPUID",
            "value": f"0x{cached_cpuid:08X}",
            "source": "architecture-probe",
        }
    if result.report is not None:
        target = result.report.target
        output["target"] = {
            "architecture": target.architecture,
            "family": target.family,
            "core_name": target.core_name,
            "revision": target.revision,
        }
        output["tables"] = [asdict(table) for table in result.report.tables]
        output["panels"] = (
            [asdict(panel) for panel in result.report.panels] if include_decoded_info else []
        )
        output["decoded_info_included"] = include_decoded_info
    return output


def decode_fault_request(
    memory: list[dict[str, Any]],
    registers: dict[str, int],
    architecture: str | None,
    include_stack: bool,
    include_decoded_info: bool,
    cached_cpuid: int | None = None,
) -> dict[str, Any]:
    """Return a structured fault report or an explicit invalid-capture error."""
    try:
        return decode_fault(
            memory, registers, architecture, include_stack, include_decoded_info, cached_cpuid
        )
    except ValueError as error:
        return {"error": str(error)}
