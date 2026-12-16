# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded reads of endpoint-qualified, GDB-declared Flash regions."""

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

import gdb

from .arch.memmap import MemoryRegion
from .cmd_svd import SvdSessionState
from .memmap_runtime import (
    gdb_memory_context,
    remote_memory_map,
    require_stopped_target,
    svd_regions,
)
from .session import SESSION, SessionSlice
from .target_context import gdb_byte_order
from .target_memory import TargetMemoryReader, TargetReadError

MAX_FIRMWARE_DUMP_BLOCK_SIZE = 1024 * 1024
_CONTEXT_TOKEN = re.compile(r"[0-9a-f]{64}")


@dataclass
class _DumpCapture:
    context: dict[str, Any]
    regions: list[dict[str, Any]]
    target: dict[str, Any]


@dataclass
class FirmwareDumpSessionState(SessionSlice):
    """Keep one endpoint-qualified candidate snapshot for bounded block reads."""

    token: str | None = None
    capture: _DumpCapture | None = None

    def reset(self) -> None:
        """Discard the snapshot when the GDB session changes targets."""
        self.token = None
        self.capture = None


def _excluded_regions(regions: list[MemoryRegion]) -> list[MemoryRegion]:
    excluded = [region for region in regions if region.kind in ("registers", "otp")]
    device = SESSION.state(SvdSessionState).device
    if device is not None:
        excluded.extend(svd_regions(device))
    return excluded


def _dump_context() -> dict[str, Any]:
    context = gdb_memory_context()
    try:
        byte_order: dict[str, str | None] = {
            "value": gdb_byte_order(),
            "source": "gdb",
            "unavailable_reason": None,
        }
    except (gdb.error, AttributeError, RuntimeError, ValueError) as error:
        byte_order = {
            "value": None,
            "source": "gdb",
            "unavailable_reason": f"GDB byte order unavailable: {error}",
        }
    context["gdb_byte_order"] = byte_order
    return context


def _candidate_snapshot() -> tuple[str, dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    require_stopped_target()
    context = _dump_context()
    regions = remote_memory_map(lambda command: gdb.execute(command, to_string=True))
    excluded = _excluded_regions(regions)
    memory = TargetMemoryReader()
    candidates: list[dict[str, Any]] = []

    for index, region in enumerate(regions):
        if region.kind != "flash" or region.source != "gdb-server" or not region.probe_allowed:
            continue

        overlaps_excluded = any(
            region.start < other.end and other.start < region.end for other in excluded
        )
        overlaps_other_declaration = any(
            other_index != index and region.start < other.end and other.start < region.end
            for other_index, other in enumerate(regions)
        )
        endpoint_errors: list[str] = []
        if overlaps_excluded or overlaps_other_declaration:
            endpoint_errors.append("region overlaps another declared memory or SVD register range")
        else:
            for address in dict.fromkeys((region.start, region.end - 1)):
                try:
                    memory.read_bytes(address, 1)
                except TargetReadError as error:
                    endpoint_errors.append(str(error))

        candidates.append(
            {
                "index": index,
                "start": region.start,
                "end": region.end,
                "kind": region.kind,
                "source": region.source,
                "name": region.name,
                "qualified": not endpoint_errors,
                "qualification": (
                    "server-declared Flash with readable first and last byte samples"
                    if not endpoint_errors
                    else "; ".join(endpoint_errors)
                ),
            }
        )

    fingerprint = SESSION.target_info
    probe, probe_reason = SESSION.context_bound_probe()
    probed_target = None if probe is None else probe.target
    variant = None if probed_target is None else probed_target.architecture_variant
    variant_reason = None
    if variant is None:
        variant_reason = (
            probe_reason
            or (None if probe is None else probe.unavailable_reason)
            or "architecture probe did not identify an instruction-set variant"
        )
    target = {
        "architecture": context["architecture"],
        "architecture_variant": {
            "value": variant,
            "source": "architecture-probe",
            "unavailable_reason": variant_reason,
        },
        "gdb_byte_order": context["gdb_byte_order"],
        "fingerprint": None if fingerprint is None else fingerprint.to_dict(),
    }
    token_payload = {
        "context": context,
        "regions": [
            {
                "index": region["index"],
                "start": region["start"],
                "end": region["end"],
                "qualified": region["qualified"],
            }
            for region in candidates
        ],
    }
    token = hashlib.sha256(
        json.dumps(token_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return token, context, candidates, target


def firmware_dump_candidates_request() -> dict[str, Any]:
    """Return only GDB-declared Flash ranges with explicit endpoint evidence.

    Returns
    -------
    dict[str, Any]
        Versioned candidate list and a token bound to the stopped GDB context
        and current server memory map.

    Raises
    ------
    gdb.error
        If the target is not connected and stopped or GDB cannot inspect its map.
    ValueError
        If the server memory map is unavailable or malformed.
    """
    token, context, candidates, target = _candidate_snapshot()
    state = SESSION.state(FirmwareDumpSessionState)
    state.token = token
    state.capture = _DumpCapture(context, candidates, target)
    return {
        "schema_version": 1,
        "context_token": token,
        "target": target,
        "regions": candidates,
    }


def firmware_dump_read_request(
    context_token: str, region_index: int, offset: int, size: int
) -> dict[str, Any]:
    """Read one bounded block from a previously qualified Flash range.

    Parameters
    ----------
    context_token
        Token returned by :func:`firmware_dump_candidates_request`.
    region_index
        Index of the selected server-declared region.
    offset
        Byte offset from the region start.
    size
        Number of bytes to read, at most ``MAX_FIRMWARE_DUMP_BLOCK_SIZE``.

    Returns
    -------
    dict[str, Any]
        Base64 bytes on success, or an explicit unreadable outcome.

    Raises
    ------
    ValueError
        If the token is stale, the region is not qualified, or the requested
        block falls outside the region or exceeds the size limit.
    """
    if _CONTEXT_TOKEN.fullmatch(context_token) is None:
        raise ValueError("context_token must be a lowercase SHA-256 token")
    if (
        isinstance(region_index, bool)
        or not isinstance(region_index, int)
        or not 0 <= region_index <= 65535
    ):
        raise ValueError("region_index must be an integer between 0 and 65535")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    if (
        isinstance(size, bool)
        or not isinstance(size, int)
        or not 1 <= size <= MAX_FIRMWARE_DUMP_BLOCK_SIZE
    ):
        raise ValueError(f"size must be between 1 and {MAX_FIRMWARE_DUMP_BLOCK_SIZE}")

    state = SESSION.state(FirmwareDumpSessionState)
    capture = state.capture
    if state.token != context_token or capture is None:
        raise ValueError("firmware dump token is stale; request firmware.dump.candidates again")
    require_stopped_target()
    if _dump_context() != capture.context:
        state.reset()
        raise ValueError(
            "target context or memory map changed; request firmware.dump.candidates again"
        )
    candidate = next(
        (region for region in capture.regions if region["index"] == region_index), None
    )
    if candidate is None or candidate["qualified"] is not True:
        raise ValueError("region is not an endpoint-qualified Flash candidate")
    region_size = candidate["end"] - candidate["start"]
    if offset + size > region_size:
        raise ValueError("requested block exceeds the Flash region")

    address = candidate["start"] + offset
    try:
        content = TargetMemoryReader().read_bytes(address, size)
    except TargetReadError as error:
        return {
            "schema_version": 1,
            "status": "unreadable",
            "address": address,
            "size": size,
            "error": str(error),
        }
    return {
        "schema_version": 1,
        "status": "readable",
        "address": address,
        "size": size,
        "content": base64.b64encode(content).decode("ascii"),
    }
