# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded local concrete Thumb execution with snapshot-data taint."""

import hashlib
import importlib
import json
import re
from typing import Any

from ..firmware import FirmwareError, FirmwareImage, FirmwareWorkspace, firmware_input_identity
from ..llm.contracts import JsonObject, JsonValue
from .provider import AnalysisError

_REGISTERS = tuple(f"r{i}" for i in range(13)) + ("sp", "lr", "pc", "xpsr")
_MAX_IMAGE_BYTES = 16 * 1024 * 1024
_MAX_SNAPSHOT_BYTES = 1024 * 1024
_ADDRESS_END = 1 << 32


class _UnknownMemory(Exception):
    def __init__(self, address: int, size: int) -> None:
        self.address = address
        self.size = size
        super().__init__(f"unknown memory at {address:#x} (size {size})")


def _uint32(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value < _ADDRESS_END:
        raise AnalysisError(f"{label} must be a 32-bit unsigned integer")
    return value


def _validate_state(state: JsonObject) -> tuple[dict[str, int], list[tuple[int, bytes]]]:
    if not isinstance(state, dict) or set(state) != {"registers", "memory"}:
        raise AnalysisError("state must contain exactly registers and memory")
    registers = state["registers"]
    if not isinstance(registers, dict) or set(registers) != set(_REGISTERS):
        raise AnalysisError("state registers must contain r0..r12, sp, lr, pc and xpsr")
    values = {name: _uint32(registers[name], name) for name in _REGISTERS}
    if values["pc"] & 1:
        raise AnalysisError("pc must be an aligned physical address; Thumb is specified by xpsr")
    if not values["xpsr"] & (1 << 24):
        raise AnalysisError("xpsr Thumb T bit must be set")
    if values["xpsr"] & ~0xF1000000:
        raise AnalysisError("xpsr contains unsupported bits (only NZCV and T are modeled)")
    memory = state["memory"]
    if not isinstance(memory, list):
        raise AnalysisError("state memory must be a list")
    blocks: list[tuple[int, bytes]] = []
    total = 0
    for item in memory:
        if not isinstance(item, dict) or set(item) != {"address", "bytes"}:
            raise AnalysisError("memory entries must contain exactly address and bytes")
        address = _uint32(item["address"], "memory address")
        text = item["bytes"]
        if not isinstance(text, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", text):
            raise AnalysisError("memory bytes must be a nonempty, even-length hex string")
        data = bytes.fromhex(text)
        total += len(data)
        if total > _MAX_SNAPSHOT_BYTES or address + len(data) > _ADDRESS_END:
            raise AnalysisError("snapshot memory exceeds the size or 32-bit address limit")
        if any(address < start + len(old) and start < address + len(data) for start, old in blocks):
            raise AnalysisError("snapshot memory blocks overlap")
        blocks.append((address, data))
    return values, blocks


def _segments(image: FirmwareImage) -> list[tuple[int, bytes]]:
    manifest = image.manifest
    artifacts = manifest["artifacts"]
    if len(artifacts) == 1 and artifacts[0]["format"] == "elf":
        if manifest["target"]["architecture"] != "EM_ARM":
            raise AnalysisError("ELF must have ARM architecture")
    segments: list[tuple[int, bytes]] = []
    total = 0
    for region in manifest["regions"]:
        for segment in region["segments"]:
            address, size = segment["start"], segment["size"]
            total += size
            if address + size > _ADDRESS_END or total > _MAX_IMAGE_BYTES:
                raise AnalysisError("firmware segments exceed the size or 32-bit address limit")
            if any(
                address < start + len(data) and start < address + size for start, data in segments
            ):
                raise AnalysisError("overlapping firmware segments are unsupported")
            with (image.directory / segment["path"]).open("rb") as stream:
                stream.seek(segment.get("file_offset", 0))
                data = stream.read(size)
            if len(data) != size or hashlib.sha256(data).hexdigest() != segment["sha256"]:
                raise AnalysisError("firmware segment changed while loading")
            segments.append((address, data))
    if not segments:
        raise AnalysisError("firmware contains no loadable segment bytes")
    return segments


def _load_triton() -> Any:
    try:
        module = importlib.import_module("triton")
    except (ImportError, OSError) as error:
        raise AnalysisError(f"triton-library is unavailable: {error}") from error
    if not callable(getattr(module, "TritonContext", None)):
        raise AnalysisError("installed triton module is not triton-library (TritonContext missing)")
    return module


def _run(
    triton: Any,
    segments: list[tuple[int, bytes]],
    registers: dict[str, int],
    blocks: list[tuple[int, bytes]],
    max_steps: int,
) -> tuple[list[JsonValue], JsonObject]:
    ctx = triton.TritonContext(triton.ARCH.ARM32)
    ctx.setThumb(True)
    known: list[tuple[int, int]] = []
    for address, data in segments + blocks:
        ctx.setConcreteMemoryAreaValue(address, data)
        known.append((address, address + len(data)))
    for address, data in blocks:
        for offset in range(len(data)):
            ctx.taintMemory(triton.MemoryAccess(address + offset, 1))
    for name in _REGISTERS:
        if name != "xpsr":
            reg = getattr(ctx.registers, "r14" if name == "lr" else name)
            ctx.setConcreteRegisterValue(reg, registers[name])
    for name, shift in (("n", 31), ("z", 30), ("c", 29), ("v", 28)):
        ctx.setConcreteRegisterValue(getattr(ctx.registers, name), (registers["xpsr"] >> shift) & 1)

    def is_known(address: int, size: int) -> bool:
        if address < 0 or size <= 0 or address + size > _ADDRESS_END:
            return False
        cursor = address
        for start, end in sorted(known):
            if start <= cursor < end:
                cursor = end
            if cursor >= address + size:
                return True
        return False

    reads: dict[tuple[int, int], bool] = {}

    def check_read(context: Any, memory: Any) -> None:
        address, size = memory.getAddress(), memory.getSize()
        if not is_known(address, size):
            raise _UnknownMemory(address, size)
        reads[(address, size)] = bool(context.isMemoryTainted(memory))

    ctx.addCallback(triton.CALLBACK.GET_CONCRETE_MEMORY_VALUE, check_read)
    trace: list[JsonValue] = []
    stop: JsonObject = {"reason": "max_steps", "limit": max_steps}
    for _ in range(max_steps):
        pc = int(ctx.getConcreteRegisterValue(ctx.registers.pc))
        if not ctx.isThumb() or pc & 1:
            stop = {"reason": "invalid_thumb_state", "address": pc}
            break
        if not is_known(pc, 2):
            stop = {"reason": "unknown_instruction_bytes", "address": pc, "size": 2}
            break
        first = bytes(ctx.getConcreteMemoryAreaValue(pc, 2))
        halfword = int.from_bytes(first, "little")
        size = 4 if halfword >> 11 in (0b11101, 0b11110, 0b11111) else 2
        if not is_known(pc, size):
            stop = {"reason": "unknown_instruction_bytes", "address": pc, "size": size}
            break
        opcode = bytes(ctx.getConcreteMemoryAreaValue(pc, size))
        reads.clear()
        instruction = triton.Instruction()
        instruction.setAddress(pc)
        instruction.setOpcode(opcode)
        try:
            fault = ctx.processing(instruction)
        except _UnknownMemory as error:
            stop = {
                "reason": "unknown_memory",
                "instruction_address": pc,
                "address": error.address,
                "size": error.size,
            }
            break
        if fault != triton.EXCEPTION.NO_FAULT:
            stop = {
                "reason": "unsupported_instruction",
                "address": pc,
                "bytes": opcode.hex(),
                "disassembly": instruction.getDisassembly(),
                "fault": int(fault),
            }
            break
        accesses: list[JsonValue] = []
        for operation, items in (
            ("read", instruction.getLoadAccess()),
            ("write", instruction.getStoreAccess()),
        ):
            for memory, ast in items:
                address, access_size = memory.getAddress(), memory.getSize()
                if operation == "write":
                    known.append((address, address + access_size))
                accesses.append(
                    {
                        "operation": operation,
                        "address": address,
                        "size": access_size,
                        "value": int(ast.evaluate()),
                        "tainted_before": reads.get((address, access_size)),
                        "tainted_after": bool(ctx.isMemoryTainted(memory)),
                    }
                )
        tainted: list[JsonValue] = [
            name
            for name in _REGISTERS
            if name != "xpsr"
            and ctx.isRegisterTainted(getattr(ctx.registers, "r14" if name == "lr" else name))
        ]
        trace.append(
            {
                "address": pc,
                "bytes": opcode.hex(),
                "disassembly": instruction.getDisassembly(),
                "memory": accesses,
                "tainted": bool(instruction.isTainted()),
                "tainted_registers_after": tainted,
            }
        )
    return trace, stop


def execute_dynamic(
    image: FirmwareImage, state: JsonObject, max_steps: int, metadata: JsonObject
) -> JsonObject:
    """Execute a bounded concrete Thumb trace using only local verified inputs.

    Parameters
    ----------
    image : FirmwareImage
        Firmware workspace entry, revalidated before and after execution.
    state : JsonObject
        Complete r0-r12, sp, lr, pc and xpsr registers and captured memory blocks.
    max_steps : int
        Maximum number of completed instructions, between 1 and 1024.
    metadata : JsonObject
        Opaque JSON provenance retained in the result.

    Returns
    -------
    JsonObject
        Instruction trace, explicit stop reason, input identity and limitations.

    Raises
    ------
    AnalysisError
        If an input, image, or Triton dependency is invalid or unavailable.
    """
    if type(max_steps) is not int or not 1 <= max_steps <= 1024:
        raise AnalysisError("max_steps must be an integer between 1 and 1024")
    if not isinstance(metadata, dict):
        raise AnalysisError("metadata must be a JSON object")
    try:
        json.dumps(metadata, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise AnalysisError(f"metadata must be JSON: {error}") from error
    registers, blocks = _validate_state(state)
    triton = _load_triton()
    try:
        selected = FirmwareWorkspace(image.directory.parent).get_image(image.image_id)
        if selected is None or selected.directory != image.directory:
            raise AnalysisError("firmware image is missing or is not in its workspace")
        identity = firmware_input_identity(selected)
        try:
            segments = _segments(selected)
            trace, stop = _run(triton, segments, registers, blocks, max_steps)
        finally:
            current = FirmwareWorkspace(image.directory.parent).get_image(image.image_id)
            if (
                current is None
                or current.directory != selected.directory
                or current.manifest != selected.manifest
                or firmware_input_identity(current) != identity
            ):
                raise AnalysisError("firmware image changed during Triton execution")
    except (FirmwareError, OSError) as error:
        raise AnalysisError(f"cannot verify firmware for Triton: {error}") from error
    return {
        "schema_version": 1,
        "engine": "triton",
        "input": {"image_id": image.image_id, "sha256": identity[0]},
        "metadata": metadata,
        "trace": trace,
        "stop": stop,
        "limitations": [
            "Concrete local replay only; no target access, symbolic inputs or path exploration.",
            "Cortex-M Thumb is assumed for BIN; ELF requires EM_ARM. Only NZCV and T xPSR "
            "bits are supported; exception, peripheral and system state are not modeled.",
            "Only supplied snapshot bytes are initially tainted; snapshot overrides firmware. "
            "Taint is Triton's propagation, not proof of control or exploitability.",
            "Triton may report an internal read of the previous destination on a store; "
            "unknown destination bytes therefore conservatively stop execution.",
            "Only file-backed firmware segment bytes are known; ELF zero-fill is not assumed. "
            "An incomplete instruction is omitted from the trace.",
        ],
    }
