# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Validate GDB/MI memory results before interpreting their bytes."""

import re

_MEMORY_BLOCK = re.compile(
    r'begin="(0x[0-9a-fA-F]+)",offset="(0x[0-9a-fA-F]+)",'
    r'end="(0x[0-9a-fA-F]+)",contents="([0-9a-fA-F]*)"'
)


class MemoryResultError(ValueError):
    """A memory response does not prove the requested bytes were read."""


def memory_bytes(response: object, address: int, length: int) -> bytes:
    """Extract exactly the requested contiguous bytes from a successful GDB/MI result.

    Parameters
    ----------
    response : object
        GDB/MI memory response.
    address : int
        Requested start address.
    length : int
        Requested number of bytes.

    Returns
    -------
    bytes
        The complete requested range.

    Raises
    ------
    MemoryResultError
        If the response is invalid, unsuccessful or incomplete.
    """
    if not isinstance(response, dict) or response.get("class") != "done":
        raise MemoryResultError("memory read did not complete successfully")
    record = response.get("record")
    prefix = "done,memory=[{"
    if (
        not isinstance(record, str)
        or len(record) > 64 * 1024
        or not record.startswith(prefix)
        or not record.endswith("}]")
    ):
        raise MemoryResultError("unrecognized memory result")
    data = bytearray()
    for block in record[len(prefix) : -2].split("},{"):
        match = _MEMORY_BLOCK.fullmatch(block)
        if match is None or len(match[4]) % 2:
            raise MemoryResultError("unrecognized memory result")
        start, offset, end = (int(match[index], 16) for index in (1, 2, 3))
        chunk = bytes.fromhex(match[4])
        if (
            start != address + len(data)
            or offset != len(data)
            or end != start + len(chunk)
            or len(data) + len(chunk) > length
        ):
            raise MemoryResultError("memory result does not cover the requested range")
        data.extend(chunk)
    if len(data) != length:
        raise MemoryResultError("memory result does not cover the requested range")
    return bytes(data)
