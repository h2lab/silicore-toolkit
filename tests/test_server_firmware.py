# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Tests for the explicit firmware-dump JSON-RPC boundary."""

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from pyGdbServer.logs import LogStore
from pyGdbServer.server import PyGdbServer, _firmware_dump_read_arguments


def _server(tmp_path: Path) -> PyGdbServer:
    server = object.__new__(PyGdbServer)
    server.logs = LogStore(tmp_path)
    server.firmware_dump_candidates = AsyncMock(
        return_value={"schema_version": 1, "context_token": "a" * 64, "regions": []}
    )
    server.firmware_dump_read = AsyncMock(return_value={"schema_version": 1, "status": "readable"})
    return server


def test_firmware_dump_candidates_rpc_dispatches_without_extra_parameters(
    tmp_path: Path,
) -> None:
    server = _server(tmp_path)

    response, subscribed = asyncio.run(
        server.handle_rpc_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "firmware.dump.candidates",
                    "params": {},
                }
            )
        )
    )

    assert subscribed is False
    assert response == {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"schema_version": 1, "context_token": "a" * 64, "regions": []},
    }
    server.firmware_dump_candidates.assert_awaited_once_with(30.0)


def test_firmware_dump_read_rpc_validates_and_dispatches_block_parameters(
    tmp_path: Path,
) -> None:
    server = _server(tmp_path)
    params = {
        "context_token": "b" * 64,
        "region_index": 2,
        "offset": 1024,
        "size": 512,
    }

    response, _ = asyncio.run(
        server.handle_rpc_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "firmware.dump.read",
                    "params": params,
                }
            )
        )
    )

    assert response is not None
    assert response["result"] == {"schema_version": 1, "status": "readable"}
    server.firmware_dump_read.assert_awaited_once_with(params, 30.0)


@pytest.mark.parametrize(
    "params",
    [
        {"context_token": "a" * 64, "region_index": True, "offset": 0, "size": 1},
        {"context_token": "a" * 64, "region_index": 0, "offset": 0, "size": 1024 * 1024 + 1},
        {"context_token": "not-a-token", "region_index": 0, "offset": 0, "size": 1},
        {
            "context_token": "a" * 64,
            "region_index": 0,
            "offset": 0,
            "size": 1,
            "address": 0x08000000,
        },
    ],
)
def test_firmware_dump_rpc_rejects_malformed_or_arbitrary_ranges(
    params: dict[str, object],
) -> None:
    with pytest.raises(ValueError):
        _firmware_dump_read_arguments(params)  # type: ignore[arg-type]
