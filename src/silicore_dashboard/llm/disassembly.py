# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded offline Thumb disassembly of explicitly supplied bytes."""

from importlib.util import find_spec
import re

from .contracts import JsonObject, JsonValue

MAX_THUMB_BYTES = 128
_BYTES = re.compile(r"(?:[0-9a-fA-F]{2} ?)+")


class DisassemblyError(ValueError):
    """The supplied instruction stream cannot be decoded."""


def available() -> bool:
    """Return whether the optional Capstone package is discoverable.

    Returns
    -------
    bool
        Whether Capstone can be located.
    """
    return find_spec("capstone") is not None


def validate_thumb(arguments: JsonObject) -> tuple[bytes, int]:
    """Validate a bounded byte stream and its actual halfword-aligned address.

    Parameters
    ----------
    arguments : JsonObject
        Hexadecimal byte pairs and integer address.

    Returns
    -------
    tuple[bytes, int]
        Validated bytes and start address.

    Raises
    ------
    DisassemblyError
        If the bytes or address are invalid.
    """
    text, address = arguments.get("bytes"), arguments.get("address")
    if not isinstance(text, str) or _BYTES.fullmatch(text) is None:
        raise DisassemblyError("bytes must contain hexadecimal byte pairs separated by spaces")
    data = bytes.fromhex(text)
    if not 1 <= len(data) <= MAX_THUMB_BYTES:
        raise DisassemblyError(f"bytes must contain 1-{MAX_THUMB_BYTES} bytes")
    if (
        isinstance(address, bool)
        or not isinstance(address, int)
        or address < 0
        or address % 2
        or address + len(data) > 2**32
    ):
        raise DisassemblyError("address must be halfword-aligned and the range must fit in 32 bits")
    return data, address


def disassemble_thumb(arguments: JsonObject) -> JsonObject:
    """Disassemble supplied bytes without accessing the target or interpreting their effects.

    Parameters
    ----------
    arguments : JsonObject
        Hexadecimal byte pairs and their actual start address.

    Returns
    -------
    JsonObject
        Instructions and explicit information about any undecoded bytes.

    Raises
    ------
    DisassemblyError
        If the input or Capstone engine is unavailable or invalid.
    """
    data, address = validate_thumb(arguments)
    try:
        import capstone  # type: ignore[import-untyped]
    except ImportError as error:
        raise DisassemblyError(
            "Capstone is unavailable; install silicore-toolkit[disassembly]"
        ) from error
    instructions: list[JsonValue] = []
    decoded = 0
    try:
        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS
        )
        for instruction in decoder.disasm(data, address):
            size = int(instruction.size)
            raw = bytes(instruction.bytes)
            instructions.append(
                {
                    "address": f"0x{int(instruction.address):08x}",
                    "bytes": raw.hex(),
                    "halfwords": [
                        f"0x{int.from_bytes(raw[index : index + 2], 'little'):04x}"
                        for index in range(0, len(raw), 2)
                    ],
                    "mnemonic": str(instruction.mnemonic),
                    "operands": str(instruction.op_str),
                }
            )
            decoded += size
    except capstone.CsError as error:
        raise DisassemblyError(f"Thumb disassembly failed: {error}") from error
    return {
        "architecture": "arm-thumb-mclass",
        "instructions": instructions,
        "complete": decoded == len(data),
        "remaining_bytes": data[decoded:].hex(),
        "note": "Instruction availability on a specific core is not validated.",
    }
