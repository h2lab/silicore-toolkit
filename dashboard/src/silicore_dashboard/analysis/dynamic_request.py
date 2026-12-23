# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Capture explicit initial state and persist bounded dynamic-analysis results."""

import asyncio
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from contextlib import closing
from uuid import uuid4

from silicore_analysis import load_svd_device

from ..firmware import FirmwareImage
from ..llm.composites.fault import register_values
from ..llm.context import RpcRequester, fetch_target_context, parse_target_context
from ..llm.contracts import JsonObject, JsonValue, TargetContext
from ..llm.firmware_evidence import validate_svd_snapshot
from ..llm.memory import memory_bytes
from ..project_state import load_discovery_context, load_local_svd, load_target_svd
from ..projects import SavedProject
from .provider import AnalysisError

_REGISTERS = tuple(f"r{i}" for i in range(13)) + ("sp", "lr", "pc", "xpsr")
_MAX_CAPTURE = 4096


def _save_private_result(destination: Path, data: bytes) -> None:
    """Persist captured target data atomically, without world-readable files."""
    temporary = destination.with_name(f".{uuid4().hex}.tmp")
    created = False
    try:
        descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        created = True
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
        try:
            os.link(temporary, destination, follow_symlinks=False)
        except FileExistsError:
            descriptor = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(descriptor, "rb") as stream:
                details = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(details.st_mode)
                    or stat.S_IMODE(details.st_mode) & 0o077
                    or stream.read() != data
                ):
                    raise AnalysisError("existing dynamic result is not private or does not match")
    finally:
        if created:
            temporary.unlink(missing_ok=True)


def parse_memory(items: object, *, target: bool) -> list[tuple[int, int | bytes]]:
    """Validate explicit captured-memory ranges or offline memory contents.

    Parameters
    ----------
    items : object
        Address and hexadecimal byte or length strings.
    target : bool
        Interpret values as capture lengths instead of byte strings.

    Returns
    -------
    list[tuple[int, int | bytes]]
        Non-overlapping ranges with their lengths or bytes.

    Raises
    ------
    AnalysisError
        If the selection is malformed, overlapping or exceeds the capture limits.
    """
    if not isinstance(items, list) or len(items) > 16:
        raise AnalysisError("memory must contain at most 16 ranges")
    result: list[tuple[int, int | bytes]] = []
    total = 0
    for item in items:
        if (
            not isinstance(item, str)
            or re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}:[0-9a-fA-F]+", item) is None
        ):
            raise AnalysisError("memory ranges must use 0xADDRESS:HEX format")
        address_text, data = item.split(":")
        address = int(address_text, 16)
        if target:
            length = int(data, 16)
            value: int | bytes = length
        else:
            if len(data) % 2:
                raise AnalysisError("offline memory data must contain whole bytes")
            value = bytes.fromhex(data)
            length = len(value)
        if not 1 <= length <= _MAX_CAPTURE or address + length > 2**32:
            raise AnalysisError("invalid memory range")
        if any(
            address < old_address + (old if isinstance(old, int) else len(old))
            and old_address < address + length
            for old_address, old in result
        ):
            raise AnalysisError("memory ranges must not overlap")
        total += length
        if total > _MAX_CAPTURE:
            raise AnalysisError("memory capture exceeds 4096 bytes")
        result.append((address, value))
    return result


def parse_registers(items: object) -> dict[str, int]:
    """Validate a complete explicit Cortex-M register snapshot.

    Parameters
    ----------
    items : object
        Register assignments in ``NAME=VALUE`` form.

    Returns
    -------
    dict[str, int]
        All required register values.

    Raises
    ------
    AnalysisError
        If any required register is missing, duplicated or invalid.
    """
    if not isinstance(items, list) or len(items) != len(_REGISTERS):
        raise AnalysisError("offline state requires r0-r12, sp, lr, pc and xpsr")
    values: dict[str, int] = {}
    for item in items:
        if not isinstance(item, str):
            raise AnalysisError("registers must use NAME=VALUE")
        match = re.fullmatch(r"([a-z][a-z0-9]*)=(0[xX][0-9a-fA-F]{1,8}|[0-9]+)", item)
        if match is None:
            raise AnalysisError("registers must use NAME=VALUE")
        name, literal = match.groups()
        value = int(literal, 16 if literal.lower().startswith("0x") else 10)
        if name not in _REGISTERS or name in values or value >= 2**32:
            raise AnalysisError(f"invalid or duplicate Cortex-M register: {name}")
        values[name] = value
    if set(values) != set(_REGISTERS):
        raise AnalysisError("offline state requires r0-r12, sp, lr, pc and xpsr")
    return values


def project_metadata(
    saved: SavedProject | None,
    ranges: list[tuple[int, int | bytes]],
    local_svd: tuple[Path, str] | None = None,
    live_svd: tuple[dict[str, object], str, str] | None = None,
) -> JsonObject:
    """Load historical discovery and SVD matches as context, not live state.

    Parameters
    ----------
    saved : SavedProject or None
        Selected project, if any.
    ranges : list[tuple[int, int | bytes]]
        Explicitly captured ranges.
    local_svd : tuple[Path, str] or None
        Selected standalone SVD and its SHA-256 digest.
    live_svd : tuple[dict[str, object], str, str] or None
        Validated target SVD, digest and target-context ID.

    Returns
    -------
    JsonObject
        Historical map and bounded SVD matches with their provenance.

    Raises
    ------
    AnalysisError
        If selected SVD content has changed or its metadata is invalid.
    """
    context = load_discovery_context(saved) if saved is not None else None
    if saved is not None and context is None:
        with closing(
            sqlite3.connect(saved.database.absolute().as_uri() + "?mode=ro", uri=True)
        ) as db:
            exists = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='contexts'"
            ).fetchone()
            if exists:
                row = db.execute(
                    "SELECT payload FROM contexts ORDER BY rowid DESC LIMIT 1"
                ).fetchone()
                if row:
                    context = parse_target_context(json.loads(row[0]))
    memory: JsonValue = json.loads(json.dumps(asdict(context.memory_map))) if context else None
    svd: JsonValue = None
    local = load_local_svd(saved) if saved is not None else local_svd
    target = load_target_svd(saved) if saved is not None else None
    device: dict[str, object] | None = None
    digest: str | None = None
    source: str | None = None
    svd_context_id: str | None = None
    if local is not None:
        if hashlib.sha256(local[0].read_bytes()).hexdigest() != local[1]:
            raise AnalysisError("selected local SVD changed")
        device = load_svd_device(local[0])
        if hashlib.sha256(local[0].read_bytes()).hexdigest() != local[1]:
            raise AnalysisError("selected local SVD changed while loading")
        digest, source = local[1], "project SVD" if saved is not None else "local SVD"
    elif target is not None:
        device = dict(target.device)
        digest, source = target.sha256, "historical target SVD"
        svd_context_id = target.context_id
    elif live_svd is not None:
        device, digest, svd_context_id = live_svd
        source = "live target SVD metadata"
    if device is not None:
        matches: list[JsonValue] = []
        truncated = False
        peripherals = device.get("peripherals")
        if not isinstance(peripherals, dict):
            raise AnalysisError("saved SVD has no peripheral list")
        for peripheral in peripherals.values():
            if not isinstance(peripheral, dict):
                raise AnalysisError("saved SVD has an invalid peripheral")
            base, registers = peripheral.get("base_address"), peripheral.get("registers")
            if (
                not isinstance(base, int)
                or isinstance(base, bool)
                or not isinstance(registers, list)
            ):
                raise AnalysisError("saved SVD has invalid peripheral metadata")
            for register in registers:
                if not isinstance(register, dict):
                    raise AnalysisError("saved SVD has an invalid register")
                offset, size = register.get("address_offset"), register.get("size")
                if not isinstance(offset, int) or not isinstance(size, int) or size <= 0:
                    raise AnalysisError("saved SVD has invalid register metadata")
                address = base + offset
                if any(
                    address < start + (item if isinstance(item, int) else len(item))
                    and start < address + (size + 7) // 8
                    for start, item in ranges
                ):
                    if len(matches) == 512:
                        truncated = True
                        break
                    matches.append(
                        {
                            "peripheral": str(peripheral.get("name")),
                            "register": str(register.get("name")),
                            "address": address,
                            "bits": size,
                        }
                    )
            if truncated:
                break
        svd = {
            "sha256": digest,
            "source": source,
            "context_id": svd_context_id,
            "device": str(device.get("name")),
            "matched_registers": matches,
            "truncated": truncated,
        }
    return {
        "project": saved.name if saved is not None else None,
        "memory_map": memory,
        "context_id": context.context_id if context else None,
        "svd": svd,
    }


def summarize_dynamic(result: JsonObject) -> JsonObject:
    """Return bounded trace counts without exposing captured state or code."""
    trace = result.get("trace")
    if not isinstance(trace, list):
        raise AnalysisError("dynamic analysis returned an invalid trace")
    tainted_instructions = 0
    taint_unavailable = 0
    for item in trace:
        if not isinstance(item, dict):
            raise AnalysisError("dynamic analysis returned an invalid trace")
        tainted = item.get("tainted")
        tainted_instructions += tainted is True
        taint_unavailable += not isinstance(tainted, bool)
    summary: JsonObject = {
        key: value
        for key, value in result.items()
        if key in {"status", "reason", "steps_executed", "limitations", "truncated"}
    }
    summary["instructions"] = len(trace)
    summary["tainted_instructions"] = tainted_instructions
    summary["taint_unavailable"] = taint_unavailable
    return summary


async def run_dynamic(
    image: FirmwareImage,
    arguments: JsonObject,
    client: RpcRequester,
    saved: SavedProject | None,
    expected_context: TargetContext | None = None,
    local_svd: tuple[Path, str] | None = None,
) -> JsonObject:
    """Capture explicit target data and persist one local dynamic trace.

    Parameters
    ----------
    image : FirmwareImage
        Image to emulate.
    arguments : JsonObject
        Trace mode, bounded initial state and instruction limit.
    client : RpcRequester
        Target transport, used only in target mode.
    saved : SavedProject or None
        Selected project, if any.
    expected_context : TargetContext or None
        Target context to enforce before a target capture.
    local_svd : tuple[Path, str] or None
        Selected standalone SVD and its SHA-256 digest.

    Returns
    -------
    JsonObject
        Result identity and trace; callers control disclosure.

    Raises
    ------
    AnalysisError
        If the initial state, target capture or trace is invalid.
    """
    mode = arguments.get("mode", "offline")
    if mode not in ("offline", "target"):
        raise AnalysisError("mode must be offline or target")
    target = mode == "target"
    memory = parse_memory(arguments.get("memory", []), target=target)
    max_steps = arguments.get("max_steps", 256)
    if isinstance(max_steps, bool) or not isinstance(max_steps, int) or not 1 <= max_steps <= 1024:
        raise AnalysisError("max_steps must be between 1 and 1024")
    metadata = await asyncio.to_thread(project_metadata, saved, memory, local_svd)
    captured: list[JsonValue] = []
    if target:
        if arguments.get("registers", []):
            raise AnalysisError("target mode captures registers; do not specify register values")
        before = await fetch_target_context(client)
        if expected_context is not None and before != expected_context:
            raise AnalysisError("target context changed before capture")
        status = await client.request("target.status")
        if not isinstance(status, dict) or status.get("state") != "stopped":
            raise AnalysisError("target must be stopped before capture")
        if metadata["svd"] is None and before.svd_file.value is not None:
            snapshot = await client.request("svd.correlation_snapshot", {})
            device, svd_digest = validate_svd_snapshot(snapshot)
            svd_metadata = await asyncio.to_thread(
                project_metadata, None, memory, None, (device, svd_digest, before.context_id)
            )
            metadata["svd"] = svd_metadata["svd"]
        response = await client.request("diagnostics.registers", {"names": list(_REGISTERS)})
        registers = register_values(response, list(_REGISTERS))
        if set(registers) != set(_REGISTERS):
            raise AnalysisError("one or more Cortex-M registers could not be captured")
        for address, length in memory:
            if not isinstance(length, int):
                raise AnalysisError("invalid target capture length")
            response = await client.request(
                "mi.execute", {"command": f"-data-read-memory-bytes 0x{address:x} {length}"}
            )
            data = memory_bytes(response, address, length)
            captured.append({"address": address, "bytes": data.hex()})
        after = await fetch_target_context(client)
        if after != before:
            raise AnalysisError("target context changed during capture")
        again = register_values(
            await client.request("diagnostics.registers", {"names": list(_REGISTERS)}),
            list(_REGISTERS),
        )
        if again != registers:
            raise AnalysisError("target registers changed during capture")
        if await client.request("target.status") != status:
            raise AnalysisError("target status changed during capture")
        if await fetch_target_context(client) != before:
            raise AnalysisError("target context changed during capture")
        metadata["live_target"] = json.loads(json.dumps(asdict(before)))
    else:
        registers = parse_registers(arguments.get("registers", []))
        for address, offline_data in memory:
            if not isinstance(offline_data, bytes):
                raise AnalysisError("invalid offline memory bytes")
            captured.append({"address": address, "bytes": offline_data.hex()})
        metadata["live_target"] = None
    register_state: JsonObject = {name: value for name, value in registers.items()}
    state: JsonObject = {"registers": register_state, "memory": captured}
    from .triton_engine import execute_dynamic

    result = await asyncio.to_thread(execute_dynamic, image, state, max_steps, metadata)
    result["initial_state"] = state
    encoded = (json.dumps(result, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    directory = image.directory / "analysis"
    if directory.is_symlink():
        raise AnalysisError("analysis directory must not be a symbolic link")
    directory.mkdir(exist_ok=True)
    destination = directory / f"triton-dynamic-{digest}.json"
    await asyncio.to_thread(_save_private_result, destination, encoded)
    return {
        "image_id": image.image_id,
        "provider": "triton",
        "result_file": destination.name,
        "result_sha256": digest,
        "result": result,
    }
