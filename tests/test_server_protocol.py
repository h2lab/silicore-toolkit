# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for pyGdbServer's network-independent protocol behavior."""

import asyncio
import base64
from dataclasses import asdict
import json
from pathlib import Path
import shutil
import socket
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve

from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.llm.approval import ApprovalRequest, ApprovalResponse
from silicore_dashboard.llm.contracts import (
    ActionEffect,
    ActionPlan,
    ContextFact,
    MemoryMapContext,
    PlannedAction,
    TargetContext,
    ToolCall,
)
from silicore_dashboard.llm.gateway import GatewayError, ToolGateway
from silicore_dashboard.llm.policy import ProtectionPolicy
from pyGdbServer.logs import LogStore
from pyGdbServer.mi import MiResult, MiSession, _decode_mi_string
from pyGdbServer.rtos import RtosProjects
from pyGdbServer.server import (
    PyGdbServer,
    _free_jlink_ports,
    _free_loopback_ports,
    _jlink_core_name,
    _ocd_listener_message,
)


def test_gdb_and_telnet_ports_are_distinct_and_available() -> None:
    """The operating system allocates two distinct free loopback ports."""
    gdb_port, telnet_port = _free_loopback_ports()

    assert 0 < gdb_port <= 65535
    assert 0 < telnet_port <= 65535
    assert gdb_port != telnet_port
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as gdb_socket,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as telnet_socket,
    ):
        gdb_socket.bind(("127.0.0.1", gdb_port))
        telnet_socket.bind(("127.0.0.1", telnet_port))


def test_jlink_gdb_telnet_and_swo_ports_are_distinct() -> None:
    """Every cluster session receives three distinct loopback ports."""
    ports = _free_jlink_ports()
    assert len(set(ports)) == 3
    assert all(0 < port <= 65535 for port in ports)
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", port))


def test_single_core_jlink_start_expands_each_instances_swo_port(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Single-core startup passes the allocated SWO port without opening any probe."""
    from dataclasses import replace

    from pyGdbServer.config import load_config
    import pyGdbServer.server as server_module

    config = replace(
        load_config(
            Path(__file__).resolve().parents[1] / "doc/examples/boards/imx8mp-m7-jlink.json"
        ),
        log_directory=tmp_path,
    )
    allocations = iter(((4000, 4001, 4002), (5000, 5001, 5002)))
    monkeypatch.setattr(server_module, "_free_jlink_ports", lambda: next(allocations))
    monkeypatch.setattr(server_module.ManagedProcess, "start", AsyncMock())

    async def exercise() -> None:
        for expected in (4002, 5002):
            server = PyGdbServer(config)
            monkeypatch.setattr(
                server, "_wait_for_ocd", AsyncMock(side_effect=RuntimeError("stop before GDB"))
            )
            with pytest.raises(RuntimeError, match="stop before GDB"):
                await server.start()
            assert server.swo_port == expected
            assert server.ocd is not None
            command = server.ocd.command
            assert command[command.index("-swoport") + 1] == str(expected)
            assert command[command.index("-port") + 1] == str(expected - 2)
            assert command[command.index("-telnetport") + 1] == str(expected - 1)

    asyncio.run(exercise())


class FakeMiSession:
    """Record console and raw MI calls made by the RPC dispatcher."""

    def __init__(self) -> None:
        """Initialize an empty call history."""
        self.calls: list[tuple[str, str, float]] = []

    async def console(self, command: str, timeout: float) -> MiResult:
        """Record a console command and return a successful result."""
        self.calls.append(("console", command, timeout))
        return MiResult("done", "done", (f"output:{command}",))

    async def execute(self, command: str, timeout: float) -> MiResult:
        """Record a raw MI command and return a successful result."""
        self.calls.append(("mi", command, timeout))
        return MiResult("done", "done", ())


def _server(tmp_path: Path) -> tuple[PyGdbServer, FakeMiSession]:
    server = object.__new__(PyGdbServer)
    server.workspace = tmp_path
    server.rtos_projects = RtosProjects(tmp_path)
    server.logs = LogStore(tmp_path)
    fake_mi = FakeMiSession()
    server.mi = fake_mi  # type: ignore[assignment]
    server._shutdown = asyncio.Event()
    return server, fake_mi


def test_command_prefixes_and_raw_mi_are_dispatched(tmp_path: Path) -> None:
    """Toolkit, GDB, monitor, and raw MI requests use their intended paths."""

    async def exercise() -> tuple[list[tuple[str, str, float]], list[dict[str, Any]]]:
        server, fake_mi = _server(tmp_path)
        responses = []
        for identifier, method, command in (
            (1, "command.execute", "lscpu"),
            (2, "command.execute", "gdb info registers"),
            (3, "command.execute", "monitor reset halt"),
            (4, "mi.execute", "-data-list-register-names"),
        ):
            response, _ = await server.handle_rpc_message(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": identifier,
                        "method": method,
                        "params": {"command": command},
                    }
                )
            )
            assert response is not None
            responses.append(response)
        return fake_mi.calls, responses

    calls, responses = asyncio.run(exercise())

    assert calls == [
        ("console", "lscpu", 30.0),
        ("console", "info registers", 30.0),
        ("console", "monitor reset halt", 30.0),
        ("mi", "-data-list-register-names", 30.0),
    ]
    assert [response["result"]["class"] for response in responses] == ["done"] * 4


@pytest.mark.parametrize(
    "command",
    [
        "memmap",
        "memmap help",
        "memmap discover --vendor st --verify",
        "memmap show",
        "memmap bases xilinx",
        "memmap probe --known --max-reads 2",
        "memmap probe --range 0x18000000:0x18000004 --allow-unsafe --ignore-memory-map",
        'memmap report "remote directory/mapping.json"',
        "gdb memmap show",
    ],
)
def test_memmap_is_dispatched_like_other_toolkit_commands(tmp_path: Path, command: str) -> None:
    """All memory operations use the common CLI path without server-side parsing."""
    server, mi = _server(tmp_path)
    response, _ = asyncio.run(
        server.handle_rpc_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "command.execute",
                    "params": {"command": command, "timeout": 60},
                }
            )
        )
    )
    expected = command[4:] if command.startswith("gdb ") else command
    assert mi.calls == [("console", expected, 60)]
    assert response["result"]["output"] == [f"output:{expected}"]


def test_memmap_execution_rpcs_are_not_special_cases(tmp_path: Path) -> None:
    """No duplicate execution API can bypass the normal command registry."""
    server, mi = _server(tmp_path)
    for method in (
        "memmap.discover",
        "memmap.probe",
        "memmap.bases",
        "memmap.report",
        "memmap.status",
    ):
        response, _ = asyncio.run(
            server.handle_rpc_message(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": method,
                    }
                )
            )
        )
        assert response["error"]["code"] == -32601
    assert not mi.calls


def test_workspace_upload_and_listing_do_not_call_gdb(tmp_path: Path) -> None:
    """Binary uploads, workspace listings, and chunked downloads bypass MI."""
    server, fake_mi = _server(tmp_path)
    directory = tmp_path / "remote files"
    directory.mkdir()
    content = b"\x00\xfffirmware\n"

    async def request(method: str, params: dict[str, Any]) -> dict[str, Any]:
        response, _ = await server.handle_rpc_message(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        )
        assert response is not None
        assert "error" not in response
        return response["result"]

    async def exercise() -> None:
        params = {"filename": "firmware.bin", "content": base64.b64encode(content).decode()}
        result = await request("workspace.upload", params)
        assert Path(result["path"]) == tmp_path / "firmware.bin"
        assert Path(result["path"]).read_bytes() == content
        assert result["size"] == len(content)
        boundary_name = "f" * 128
        result = await request(
            "workspace.upload",
            {"filename": boundary_name, "content": base64.b64encode(content).decode()},
        )
        assert Path(result["path"]) == tmp_path / boundary_name
        default = await request("workspace.list", {})
        assert default["path"] == str(tmp_path)
        assert {"name": "firmware.bin", "is_directory": False} in default["entries"]
        assert {"name": "remote files", "is_directory": True} in default["entries"]
        await request("workspace.upload", {"filename": "empty", "content": ""})
        assert (tmp_path / "empty").read_bytes() == b""
        await request("workspace.upload", {"filename": "firmware.bin", "content": ""})
        assert (tmp_path / "firmware.bin").read_bytes() == b""
        dump = bytes(range(256)) * 5_000
        (tmp_path / "dump.bin").write_bytes(dump)
        first_chunk = await request(
            "workspace.download",
            {"filename": "dump.bin", "offset": 0, "chunk_size": 1024 * 1024},
        )
        second_chunk = await request(
            "workspace.download",
            {
                "filename": "dump.bin",
                "offset": len(base64.b64decode(first_chunk["content"])),
                "chunk_size": 1024 * 1024,
            },
        )
        assert first_chunk["size"] == len(dump)
        assert (
            base64.b64decode(first_chunk["content"]) + base64.b64decode(second_chunk["content"])
            == dump
        )
        empty = await request(
            "workspace.download",
            {"filename": "empty", "offset": 0, "chunk_size": 1024},
        )
        assert base64.b64decode(empty["content"]) == b""

    asyncio.run(exercise())
    assert fake_mi.calls == []


@pytest.mark.parametrize(
    "method, params, code",
    [
        ("workspace.upload", {"filename": "../escape", "content": ""}, -32602),
        ("workspace.upload", {"filename": "nested/escape", "content": ""}, -32602),
        ("workspace.upload", {"filename": "nested\\escape", "content": ""}, -32602),
        ("workspace.upload", {"filename": ".", "content": ""}, -32602),
        ("workspace.upload", {"filename": "f" * 129, "content": ""}, -32602),
        ("workspace.upload", {"filename": "file", "content": "!"}, -32602),
        ("workspace.upload", {"filename": "file", "content": 42}, -32602),
        ("workspace.upload", {"filename": "file"}, -32602),
        ("workspace.list", {"directory": 42}, -32602),
        ("workspace.list", {"directory": "missing"}, -32602),
        ("workspace.upload", {"filename": "file", "content": "", "directory": "."}, -32602),
        (
            "workspace.download",
            {"filename": "file", "directory": ".", "offset": 0, "chunk_size": 1024},
            -32602,
        ),
        (
            "workspace.download",
            {"filename": "../outside", "offset": 0, "chunk_size": 1024},
            -32602,
        ),
        (
            "workspace.download",
            {"filename": "nested/file", "offset": 0, "chunk_size": 1024},
            -32602,
        ),
        (
            "workspace.download",
            {"filename": "f" * 129, "offset": 0, "chunk_size": 1024},
            -32602,
        ),
        (
            "workspace.download",
            {"filename": "file", "offset": -1, "chunk_size": 1024},
            -32602,
        ),
        (
            "workspace.download",
            {"filename": "file", "offset": 0, "chunk_size": 1024},
            -32000,
        ),
    ],
)
def test_workspace_errors_do_not_call_gdb(
    tmp_path: Path, method: str, params: dict[str, Any], code: int
) -> None:
    """Invalid file requests fail without dispatching a GDB command."""
    server, fake_mi = _server(tmp_path)
    response, _ = asyncio.run(
        server.handle_rpc_message(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        )
    )
    assert response is not None
    assert response["error"]["code"] == code
    assert fake_mi.calls == []


@pytest.mark.parametrize(
    "params",
    [
        {"directory": "."},
        {"directory": ".."},
        {"directory": "/tmp"},
        {"directory": "nested"},
        {"directory": None},
        {"filename": "file"},
    ],
)
def test_workspace_list_rejects_all_parameters(tmp_path: Path, params: dict[str, Any]) -> None:
    """Even existing directories and unrelated parameters are refused by the RPC."""
    server, fake_mi = _server(tmp_path)
    (tmp_path / "nested").mkdir()

    response, _ = asyncio.run(
        server.handle_rpc_message(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "workspace.list", "params": params})
        )
    )

    assert response is not None
    assert response["error"]["code"] == -32602
    assert response["error"]["message"] == "workspace.list does not accept parameters"
    assert fake_mi.calls == []


@pytest.mark.parametrize("include_params", [False, True])
def test_workspace_list_only_returns_sorted_direct_children(
    tmp_path: Path, include_params: bool
) -> None:
    """Lists the workspace without descending into subdirectories or the parent."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    server, fake_mi = _server(tmp_path)
    server.workspace = workspace
    (workspace / "z.bin").write_bytes(b"data")
    (workspace / "images").mkdir()
    (workspace / "images" / "hidden.bin").write_bytes(b"nested")
    (tmp_path / "outside.bin").write_bytes(b"outside")
    request: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": "workspace.list"}
    if include_params:
        request["params"] = {}
    response, _ = asyncio.run(server.handle_rpc_message(json.dumps(request)))

    assert response is not None
    assert response["result"] == {
        "path": str(workspace),
        "entries": [
            {"name": "images", "is_directory": True},
            {"name": "z.bin", "is_directory": False},
        ],
    }
    assert fake_mi.calls == []


def test_workspace_list_reports_unavailable_workspace(tmp_path: Path) -> None:
    """A missing workspace is an RPC error, not a successful empty listing."""
    server, fake_mi = _server(tmp_path)
    server.workspace = tmp_path / "missing"

    response, _ = asyncio.run(
        server.handle_rpc_message('{"jsonrpc":"2.0","id":1,"method":"workspace.list"}')
    )

    assert response is not None
    assert response["error"]["code"] == -32000
    assert str(server.workspace) in response["error"]["message"]
    assert fake_mi.calls == []


@pytest.mark.parametrize("filename", ["memory dump.bin", "f" * 128])
def test_workspace_erase_deletes_only_the_named_file(tmp_path: Path, filename: str) -> None:
    """Erasing a valid basename leaves other workspace files unchanged and bypasses MI."""
    server, fake_mi = _server(tmp_path)
    target = tmp_path / filename
    target.write_bytes(b"dump")
    other = tmp_path / "keep.bin"
    other.write_bytes(b"keep")

    response, _ = asyncio.run(
        server.handle_rpc_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "workspace.erase",
                    "params": {"filename": filename},
                }
            )
        )
    )

    assert response is not None
    assert response["result"] == {"path": str(target)}
    assert not target.exists()
    assert other.read_bytes() == b"keep"
    assert fake_mi.calls == []


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"filename": None},
        {"filename": 42},
        {"filename": ""},
        {"filename": "."},
        {"filename": ".."},
        {"filename": "../keep.bin"},
        {"filename": "sub/file"},
        {"filename": "sub\\file"},
        {"filename": "/tmp/file"},
        {"filename": "f" * 129},
        {"filename": "file\0"},
        {"filename": "keep.bin", "directory": "."},
        {"filename": "keep.bin", "directory": "/tmp"},
        {"filename": "keep.bin", "approved": True},
    ],
)
def test_workspace_erase_rejects_invalid_parameters(tmp_path: Path, params: dict[str, Any]) -> None:
    """Invalid basenames and path overrides cannot delete any file."""
    server, fake_mi = _server(tmp_path)
    target = tmp_path / "keep.bin"
    target.write_bytes(b"keep")

    response, _ = asyncio.run(
        server.handle_rpc_message(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "workspace.erase", "params": params})
        )
    )

    assert response is not None
    assert response["error"]["code"] == -32602
    assert target.read_bytes() == b"keep"
    assert fake_mi.calls == []


@pytest.mark.parametrize("kind", ["missing", "directory", "permission"])
def test_workspace_erase_reports_filesystem_errors(
    tmp_path: Path, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing files, directories and denied access are errors, never successful deletions."""
    server, fake_mi = _server(tmp_path)
    target = tmp_path / "target"
    if kind == "directory":
        target.mkdir()
        (target / "keep.bin").write_bytes(b"keep")
    elif kind == "permission":
        target.write_bytes(b"keep")
        monkeypatch.setattr(Path, "unlink", Mock(side_effect=PermissionError("access denied")))

    response, _ = asyncio.run(
        server.handle_rpc_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "workspace.erase",
                    "params": {"filename": "target"},
                }
            )
        )
    )

    assert response is not None
    assert response["error"]["code"] == -32000
    if kind == "directory":
        assert (target / "keep.bin").read_bytes() == b"keep"
    elif kind == "permission":
        assert response["error"]["message"] == "access denied"
        assert target.read_bytes() == b"keep"
    assert fake_mi.calls == []


@pytest.mark.parametrize("kind", ["file", "directory", "missing"])
def test_workspace_erase_does_not_follow_symbolic_links(tmp_path: Path, kind: str) -> None:
    """Only the workspace link is removed, never its target outside the workspace."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    server, fake_mi = _server(workspace)
    outside = tmp_path / "outside"
    if kind == "file":
        outside.write_bytes(b"keep")
    elif kind == "directory":
        outside.mkdir()
        (outside / "keep.bin").write_bytes(b"keep")
    link = workspace / "link"
    link.symlink_to(outside, target_is_directory=kind == "directory")

    response, _ = asyncio.run(
        server.handle_rpc_message(
            '{"jsonrpc":"2.0","id":1,"method":"workspace.erase","params":{"filename":"link"}}'
        )
    )

    assert response is not None
    assert response["result"] == {"path": str(link)}
    assert not link.is_symlink()
    if kind == "file":
        assert outside.read_bytes() == b"keep"
    elif kind == "directory":
        assert (outside / "keep.bin").read_bytes() == b"keep"
    else:
        assert not outside.exists()
    assert fake_mi.calls == []


@pytest.mark.parametrize("approved", [None, False, True])
def test_agent_workspace_erase_requires_auditor_consent_over_websocket(
    tmp_path: Path, approved: bool | None
) -> None:
    """The real erase RPC cannot run before explicit approval of its exact filename."""
    server, fake_mi = _server(tmp_path)
    target = tmp_path / "dump.bin"
    target.write_bytes(b"dump")
    fact = ContextFact("test", "configuration")
    context = TargetContext(
        "ctx-1", fact, fact, fact, fact, fact, fact, MemoryMapContext((), "test"), fact
    )
    server.target_context = AsyncMock(return_value=asdict(context))
    plan = ActionPlan(
        "erase-plan",
        context.context_id,
        "Remove obsolete dump",
        (
            PlannedAction(
                ToolCall("erase", "workspace_erase", {"filename": target.name}),
                "Clean workspace",
                (ActionEffect.OBSERVE,),
            ),
        ),
    )
    approvals: list[ApprovalRequest] = []

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        approvals.append(request)
        assert target.read_bytes() == b"dump"
        payload = json.loads(request.payload_json)
        assert payload["plan"]["steps"][0]["effects"] == ["persistent_change"]
        assert payload["rpc_calls"][0]["method"] == "workspace.erase"
        assert payload["rpc_calls"][0]["params"]["filename"] == target.name
        return request.respond(approved=approved is True)

    async def exercise() -> None:
        async with serve(server._handle_connection, "127.0.0.1", 0) as listener:
            port = listener.sockets[0].getsockname()[1]
            app = SilicoreDashboardApp(f"ws://127.0.0.1:{port}")
            await app.client.connect()
            try:
                gateway = ToolGateway(
                    app.client,
                    ProtectionPolicy(),
                    approver=approve if approved is not None else None,
                )
                if approved:
                    results = await gateway.execute(plan, context)
                    assert len(results) == 1
                    assert not results[0].is_error
                    assert json.loads(results[0].content)["result"] == {"path": str(target)}
                    assert not target.exists()
                else:
                    with pytest.raises(GatewayError, match="blocked|rejected"):
                        await gateway.execute(plan, context)
                    assert target.read_bytes() == b"dump"
            finally:
                await app.client.close()

    asyncio.run(exercise())
    assert len(approvals) == (0 if approved is None else 1)
    assert fake_mi.calls == []


def test_workspace_upload_size_limit(tmp_path: Path) -> None:
    """The server accepts the size boundary and rejects larger uploads without MI."""
    server, fake_mi = _server(tmp_path)

    async def exercise() -> None:
        for size in (5 * 1024 * 1024, 5 * 1024 * 1024 + 1):
            response, _ = await server.handle_rpc_message(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "workspace.upload",
                        "params": {
                            "filename": "large.bin",
                            "content": base64.b64encode(bytes(size)).decode("ascii"),
                        },
                    }
                )
            )
            assert response is not None
            if size == 5 * 1024 * 1024:
                assert response["result"]["size"] == size
            else:
                assert response["error"]["code"] == -32602
        assert (tmp_path / "large.bin").stat().st_size == 5 * 1024 * 1024

    asyncio.run(exercise())
    assert fake_mi.calls == []


def test_workspace_download_rejects_files_resolving_outside_the_workspace(tmp_path: Path) -> None:
    """Downloads cannot follow symbolic links out of the server workspace."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    secret = tmp_path / "secret.bin"
    secret.write_bytes(b"secret")
    (workspace / "link.bin").symlink_to(secret)
    server, _ = _server(workspace)
    response, _ = asyncio.run(
        server.handle_rpc_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "workspace.download",
                    "params": {
                        "filename": "link.bin",
                        "offset": 0,
                        "chunk_size": 1024,
                    },
                }
            )
        )
    )

    assert response is not None
    assert response["error"]["code"] == -32602


def test_client_workspace_commands_over_websocket_do_not_call_gdb(tmp_path: Path) -> None:
    """Actual client commands install and list files through the server transport."""
    server, fake_mi = _server(tmp_path)
    source_directory = tmp_path / "client"
    source_directory.mkdir()
    source = source_directory / "firmware image.bin"
    content = b"\x00\xfffirmware\n"
    source.write_bytes(content)
    remote_directory = tmp_path / "server"
    remote_directory.mkdir()
    dump = bytes(range(256)) * 5_000
    (remote_directory / "memory dump.bin").write_bytes(dump)
    local_directory = source_directory / "downloads"
    local_directory.mkdir()
    server.workspace = remote_directory

    async def exercise() -> None:
        async with serve(server._handle_connection, "127.0.0.1", 0) as listener:
            port = listener.sockets[0].getsockname()[1]
            app = SilicoreDashboardApp(f"ws://127.0.0.1:{port}")
            app._append_output = Mock()
            await app.client.connect()
            app._connected = True
            try:
                await app.execute_command(f'upload "{source}"')
                assert (remote_directory / source.name).read_bytes() == content
                await app.execute_command("ls")
                app._append_output.assert_any_call(f"  {source.name}")
                await app.execute_command(f'upload "{source}" "{remote_directory}"')
                assert app._append_output.call_args.kwargs == {"error": True}
                await app.execute_command(f'ls "{remote_directory}"')
                app._append_output.assert_called_with("Usage: ls", error=True)
                await app.execute_command("ls missing")
                app._append_output.assert_called_with("Usage: ls", error=True)
                await app.execute_command(f'download "memory dump.bin" "{local_directory}"')
                assert (local_directory / "memory dump.bin").read_bytes() == dump
            finally:
                await app.client.close()

    asyncio.run(exercise())
    assert fake_mi.calls == []


def test_json_rpc_errors_and_notification(tmp_path: Path) -> None:
    """Malformed input, unknown methods, and notifications follow JSON-RPC 2.0."""

    async def exercise() -> tuple[dict[str, Any], dict[str, Any], object]:
        server, _ = _server(tmp_path)
        parse_error, _ = await server.handle_rpc_message("{")
        method_error, _ = await server.handle_rpc_message(
            '{"jsonrpc":"2.0","id":7,"method":"missing"}'
        )
        notification, _ = await server.handle_rpc_message(
            '{"jsonrpc":"2.0","method":"logs.subscribe"}'
        )
        assert parse_error is not None
        assert method_error is not None
        return parse_error, method_error, notification

    parse_error, method_error, notification = asyncio.run(exercise())

    assert parse_error["error"]["code"] == -32700
    assert method_error["error"]["code"] == -32601
    assert notification is None


def test_invalid_json_rpc_notification_has_no_response(tmp_path: Path) -> None:
    """Valid notifications never receive a response, including dispatch errors."""

    async def exercise() -> object:
        server, _ = _server(tmp_path)
        response, _ = await server.handle_rpc_message('{"jsonrpc":"2.0","method":"missing"}')
        return response

    assert asyncio.run(exercise()) is None


def test_mi_c_string_decodes_terminal_escape_and_utf8() -> None:
    """MI C escapes are decoded without corrupting literal Unicode text."""
    assert _decode_mi_string('"\\e[31mSTM32 µC\\n\\342\\224\\201"') == ("\x1b[31mSTM32 µC\n━")


def test_logs_are_ordered_retrievable_and_persistent(tmp_path: Path) -> None:
    """The in-memory log view and JSONL history contain the same events."""
    logs = LogStore(tmp_path)
    logs.append("ocd", "stdout", "ready\n")
    logs.append("gdb", "mi", "(gdb)\n")

    assert [event["sequence"] for event in logs.get(since=1)] == [2]
    records = [json.loads(line) for line in logs.path.read_text(encoding="utf-8").splitlines()]
    assert [record["message"] for record in records] == ["ready", "(gdb)"]


def test_mi_publishes_console_output_after_async_continue_stops(tmp_path: Path) -> None:
    """Breakpoint command output remains available after MI reports continue running."""

    async def exercise() -> list[dict[str, int | str]]:
        logs = LogStore(tmp_path)
        session = MiSession("unused-gdb", (), logs)
        reader = asyncio.StreamReader()
        reader.feed_data(
            b"1^running\n"
            b'*running,thread-id="all"\n'
            b'~"scheduler trace result\\n"\n'
            b'*stopped,reason="breakpoint-hit",thread-id="1"\n'
            b'~"late breakpoint callback output\\n"\n'
        )
        reader.feed_eof()
        await session._read_stdout(reader)
        return [event for event in logs.get() if event["stream"] == "console"]

    output_events = asyncio.run(exercise())

    assert [event["message"] for event in output_events] == [
        "scheduler trace result",
        "late breakpoint callback output",
    ]


def test_known_ocds_use_passive_listener_readiness() -> None:
    """Known OCDs are recognized by their listener logs, without TCP probes."""
    assert _ocd_listener_message("pyocd", 43123) == "GDB server listening on port 43123"
    assert _ocd_listener_message("openocd", 43123) == "Listening on port 43123 for gdb connections"
    assert _ocd_listener_message("JLinkGDBServer", 43123) == "Connected to target"
    assert _ocd_listener_message("/opt/SEGGER/JLinkGDBServerCLExe", 43123) == (
        "Connected to target"
    )
    assert _ocd_listener_message("vendor-ocd", 43123) is None


def _jlink_startup_server(tmp_path: Path, messages: list[str]) -> PyGdbServer:
    server, _ = _server(tmp_path)
    server.config = SimpleNamespace(
        ocd_path="JLinkGDBServer",
        backend_identifier="jlinkgdbserver",
        startup_timeout=0.01,
        jlink_core_devices=(),
    )
    server.ocd = SimpleNamespace(process=SimpleNamespace(returncode=None))
    server.gdb_port = 43123
    for message in messages:
        server.logs.append("ocd", "stdout", message)
    return server


def test_jlink_readiness_does_not_open_a_test_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the target-ready banner permits starting GDB, without a TCP probe."""
    probe = AsyncMock(side_effect=AssertionError("Unexpected TCP probe"))
    monkeypatch.setattr(asyncio, "open_connection", probe)
    server = _jlink_startup_server(
        tmp_path,
        [
            "Listening on TCP/IP port 43123",
            "Connected to target",
        ],
    )
    asyncio.run(server._wait_for_ocd())
    probe.assert_not_called()


def test_jlink_listening_port_is_not_target_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The listener opens before J-Link has connected to the target CPU."""
    probe = AsyncMock(side_effect=AssertionError("Unexpected TCP probe"))
    monkeypatch.setattr(asyncio, "open_connection", probe)
    server = _jlink_startup_server(tmp_path, ["Listening on TCP/IP port 43123"])
    with pytest.raises(TimeoutError, match="did not become ready"):
        asyncio.run(server._wait_for_ocd())
    probe.assert_not_called()


@pytest.mark.parametrize("returncode", [None, 1])
def test_jlink_target_failure_reports_the_actual_startup_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, returncode: int | None
) -> None:
    """Reproduce the i.MX8MP failure rather than reporting a later GDB timeout."""
    probe = AsyncMock(side_effect=AssertionError("Unexpected TCP probe"))
    monkeypatch.setattr(asyncio, "open_connection", probe)
    server = _jlink_startup_server(
        tmp_path,
        [
            "Listening on TCP/IP port 43123",
            "WARNING: Identified core does not match configuration. "
            "(Found: Cortex-M0, Configured: Cortex-M7)",
            "ERROR: Failed to halt CPU.",
            "ERROR: Could not connect to target.",
        ],
    )
    server.ocd.process.returncode = returncode
    with pytest.raises(RuntimeError, match="J-Link startup failed") as error:
        asyncio.run(server._wait_for_ocd())
    assert "Found: Cortex-M0, Configured: Cortex-M7" in str(error.value)
    assert "Could not connect to target" in str(error.value)
    probe.assert_not_called()


@pytest.mark.parametrize("name", ["Cortex-M0+", "Cortex-M4", "Cortex-M7", "Cortex-M33"])
def test_jlink_core_identity_parses_detected_names_not_board_devices(name: str) -> None:
    """The connected CPU is independent of SEGGER's configured device name."""
    assert (
        _jlink_core_name(
            [
                "Target device: SOME_VENDOR_DEVICE",
                "Connecting to target...",
                f"JTAG ID: 0x5BA00477 ({name})",
                "Connected to target",
            ]
        )
        == name
    )
    assert _jlink_core_name([f"Found {name} r1p2", "Connected to target"]) == name


@pytest.mark.parametrize(
    "messages",
    [
        ["Target device: Cortex-M7", "Connected to target"],
        ["JTAG ID: 0x5BA00477 (Cortex-M7)"],
        ["JTAG ID: 0x5BA00477 (Cortex-A53)", "Connected to target"],
        ["Found Cortex-R52", "Connected to target"],
        ["Found Cortex-M4", "Found Cortex-M7", "Connected to target"],
        ["Found Cortex-M7", "ERROR: Could not connect to target.", "Connected to target"],
        [
            "Found Cortex-M0",
            "WARNING: Identified core does not match configuration.",
            "Connected to target",
        ],
        ["Found Cortex-M7", "Connected to target", "Connecting to target..."],
    ],
)
def test_jlink_core_identity_rejects_incomplete_or_conflicting_logs(messages: list[str]) -> None:
    """Do not manufacture a CPU identity from configured, failed or ambiguous targets."""
    assert _jlink_core_name(messages) is None


def test_jlink_core_registration_uses_only_the_existing_gdb_session(tmp_path: Path) -> None:
    """Pass connected identity without monitor queries, AP scans or target-memory access."""
    server = _jlink_startup_server(
        tmp_path,
        [
            "Connecting to target...",
            "JTAG ID: 0x5BA00477 (Cortex-M4)",
            "Connected to target",
        ],
    )
    server._status_core_discovery_failed = True
    server.mi.console = AsyncMock(return_value=MiResult("done", "done", ()))
    asyncio.run(server._register_jlink_core())
    server.mi.console.assert_awaited_once_with(
        'python from pyGdbToolkit.core_runtime import CORES; CORES.register_jlink_core("Cortex-M4")'
    )
    assert not server._status_core_discovery_failed


def test_jlink_core_registration_does_not_guess_when_logs_are_missing(tmp_path: Path) -> None:
    """Ordinary server startup remains usable without a known core-log format."""
    server = _jlink_startup_server(tmp_path, ["Connected to target"])
    server.mi.console = AsyncMock()
    asyncio.run(server._register_jlink_core())
    server.mi.console.assert_not_called()


def test_jlink_cluster_registration_preserves_initial_ocd_index(tmp_path: Path) -> None:
    """The initial core is the mapped device ID, not spelling, order or inferior number."""
    server = _jlink_startup_server(tmp_path, ["Connected to target"])
    server.config.jlink_core_devices = ("VendorPrimaryCPU", "VendorSecondaryCPU")
    server.config.ocd_args = ("-device", "VendorSecondaryCPU")
    server.config.jlink_cluster = lambda: {7: "VendorPrimaryCPU", 12: "VendorSecondaryCPU"}
    server.core_endpoints = {7: "127.0.0.1:4000", 12: "127.0.0.1:4002"}
    server.mi.console = AsyncMock(return_value=MiResult("done", "done", ()))
    asyncio.run(server._register_jlink_core())
    server.mi.console.assert_awaited_once_with(
        "python from pyGdbToolkit.core_runtime import CORES; "
        "CORES.register_jlink_cluster({7: '127.0.0.1:4000', 12: '127.0.0.1:4002'}, 12, {7: 'VendorPrimaryCPU', 12: 'VendorSecondaryCPU'})"
    )


def test_secondary_jlink_readiness_uses_its_own_log_source(tmp_path: Path) -> None:
    """A ready primary server cannot hide a failed secondary attachment."""
    server = _jlink_startup_server(tmp_path, ["Connected to target"])
    process = SimpleNamespace(name="ocd-core-1", process=SimpleNamespace(returncode=None))
    server.logs.append("ocd-core-1", "stderr", "ERROR: Target connection failed.")
    with pytest.raises(RuntimeError, match="startup failed"):
        asyncio.run(server._wait_for_ocd(process, 4001))


def test_target_status_reports_thread_state_and_discovered_access_port(tmp_path: Path) -> None:
    """The target dashboard gets state and Access Port data from structured sources."""

    class TargetMiSession(FakeMiSession):
        async def execute(self, command: str, timeout: float = 30.0) -> MiResult:
            self.calls.append(("mi", command, timeout))
            return MiResult(
                "done",
                'done,threads=[{id="1",state="stopped"}],current-thread-id="1"',
                (),
            )

        async def console(self, command: str, timeout: float = 30.0) -> MiResult:
            self.calls.append(("console", command, timeout))
            return MiResult("done", "done", ('PYGDBSERVER_CORE_JSON:{"core":{"id":0}}',))

    server = object.__new__(PyGdbServer)
    server.logs = LogStore(tmp_path)
    server.mi = TargetMiSession()  # type: ignore[assignment]
    server.logs.append("ocd", "stderr", "AHB5-AP#0 IDR = 0x14770015")

    status = asyncio.run(server.target_status())

    assert status == {
        "state": "stopped",
        "thread_id": "1",
        "core": "0",
        "access_port": "AHB5-AP#0",
        "access_ports": ["AHB5-AP#0"],
    }


def test_target_status_stops_failed_discovery_without_monitor_core(tmp_path: Path) -> None:
    """J-Link state polling does not retry failed core discovery or issue monitor core."""

    class UnsupportedCoreMiSession(FakeMiSession):
        async def execute(self, command: str, timeout: float = 30.0) -> MiResult:
            self.calls.append(("mi", command, timeout))
            return MiResult(
                "done", 'done,threads=[{id="1",state="stopped"}],current-thread-id="1"', ()
            )

        async def console(self, command: str, timeout: float = 30.0) -> MiResult:
            self.calls.append(("console", command, timeout))
            assert command != "monitor core"
            raise RuntimeError("Hardware core discovery is not supported for OCD jlink")

    server, _ = _server(tmp_path)
    server.mi = UnsupportedCoreMiSession()  # type: ignore[assignment]

    async def exercise() -> None:
        for _ in range(3):
            status = await server.target_status()
            assert status["core"] is None
            assert status["state"] == "stopped"
            assert status["thread_id"] == "1"

    asyncio.run(exercise())
    assert len([call for call in server.mi.calls if call[0] == "console"]) == 1
    assert len([call for call in server.mi.calls if call[0] == "mi"]) == 3


def test_svd_peripherals_returns_structured_device_metadata(tmp_path: Path) -> None:
    """The SVD tree endpoint returns a JSON payload independent of Rich tables."""

    class SvdMiSession(FakeMiSession):
        async def console(self, command: str, timeout: float = 30.0) -> MiResult:
            self.calls.append(("console", command, timeout))
            data = {
                "device": "TestDevice",
                "peripherals": [
                    {
                        "name": "GPIOA",
                        "description": "GPIO port A",
                        "base_address": 0x48000000,
                        "registers": [],
                    }
                ],
            }
            return MiResult(
                "done",
                "done",
                ("PYGDBSERVER_SVD_JSON:" + json.dumps(data),),
            )

    server = object.__new__(PyGdbServer)
    server.mi = SvdMiSession()  # type: ignore[assignment]

    result = asyncio.run(server.svd_peripherals())

    assert result["loaded"] is True
    assert result["device"] == "TestDevice"
    assert result["peripherals"][0]["name"] == "GPIOA"


def test_svd_correlation_snapshot_rpc_uses_fixed_gdb_operation(tmp_path: Path) -> None:
    server, _ = _server(tmp_path)

    class SnapshotMiSession(FakeMiSession):
        response: dict[str, Any] = {
            "schema_version": 1,
            "device": {"name": "Test"},
            "sha256": "a" * 64,
        }

        async def console(self, command: str, timeout: float = 30.0) -> MiResult:
            self.calls.append(("console", command, timeout))
            return MiResult(
                "done", "done", ("PYGDBSERVER_SVD_CORRELATION_JSON:" + json.dumps(self.response),)
            )

    mi = SnapshotMiSession()
    server.mi = mi  # type: ignore[assignment]

    async def exercise() -> None:
        result, _ = await server._dispatch("svd.correlation_snapshot", {"timeout": 12})
        assert result["device"]["name"] == "Test"
        assert "correlation_snapshot_request()" in mi.calls[0][1]
        assert mi.calls[0][2] == 12
        with pytest.raises(ValueError, match="Unexpected parameters"):
            await server._dispatch("svd.correlation_snapshot", {"unexpected": True})
        mi.response = {"error": "no SVD device is loaded"}
        with pytest.raises(RuntimeError, match="no SVD device"):
            await server._dispatch("svd.correlation_snapshot", {})

    asyncio.run(exercise())


def test_svd_agent_rpc_validates_arguments_and_escapes_gdb_input(tmp_path: Path) -> None:
    """Only validated data is embedded in the fixed GDB-side agent functions."""
    server, _ = _server(tmp_path)

    class AgentMiSession(FakeMiSession):
        async def console(self, command: str, timeout: float = 30.0) -> MiResult:
            self.calls.append(("console", command, timeout))
            return MiResult("done", "done", ('PYGDBSERVER_SVD_AGENT_JSON:{"device":"Test"}',))

    agent = AgentMiSession()
    server.mi = agent  # type: ignore[assignment]

    async def exercise() -> None:
        params = {
            "peripheral": "GPIO'A",
            "registers": ["CR"],
            "include_fields": True,
            "timeout": 12,
        }
        result, _ = await server._dispatch("svd.inspect", params)
        assert result == {"device": "Test"}
        assert agent.calls[0][2] == 12
        assert "inspect_request" in agent.calls[0][1]
        assert repr(params["peripheral"]) in agent.calls[0][1]
        with pytest.raises(ValueError):
            await server._dispatch("svd.inspect", {**params, "unexpected": True})
        with pytest.raises(ValueError):
            await server._dispatch("svd.read_register", {**params, "address": 0})
        assert len(agent.calls) == 1
        read_params = {
            **params,
            "fingerprint": "a" * 64,
            "register": "CR",
            "address": 0x48000004,
            "length": 4,
        }
        result, _ = await server._dispatch("svd.read_register", read_params)
        assert result == {"device": "Test"}
        assert "read_request" in agent.calls[1][1]
        with pytest.raises(ValueError):
            await server._dispatch("svd.read_register", {**read_params, "fingerprint": "invalid"})
        assert len(agent.calls) == 2

    asyncio.run(exercise())


def test_diagnostic_capture_rpc_validates_before_dispatch(tmp_path: Path) -> None:
    """Only explicit register names and bounded captures reach the fixed GDB functions."""
    server, _ = _server(tmp_path)

    class DiagnosticMiSession(FakeMiSession):
        async def console(self, command: str, timeout: float = 30.0) -> MiResult:
            self.calls.append(("console", command, timeout))
            return MiResult("done", "done", ('PYGDBSERVER_DIAGNOSTIC_CAPTURE_JSON:{"ok":true}',))

    agent = DiagnosticMiSession()
    server.mi = agent  # type: ignore[assignment]

    async def exercise() -> None:
        result, _ = await server._dispatch("diagnostics.registers", {"names": ["pc", "lr"]})
        assert result == {"ok": True}
        assert "capture_registers" in agent.calls[-1][1]
        for names in ([], ["pc", "PC"], ["pc'); print('injected"], [True]):
            with pytest.raises(ValueError):
                await server._dispatch("diagnostics.registers", {"names": names})
        params = {
            "memory": [{"address": 0xE000ED00, "bytes": "40c20f41"}],
            "registers": {"lr": 0xFFFFFFFD},
            "architecture": "arm'quoted",
            "include_stack": False,
            "include_decoded_info": True,
        }
        result, _ = await server._dispatch("diagnostics.decode_fault", params)
        assert result == {"ok": True}
        assert "decode_fault_request" in agent.calls[-1][1]
        assert repr(params) in agent.calls[-1][1]
        result, _ = await server._dispatch(
            "diagnostics.decode_fault", {**params, "cached_cpuid": 0x410FC240}
        )
        assert result == {"ok": True}
        for invalid in (
            {**params, "memory": [{"address": 0, "bytes": "0g"}]},
            {
                **params,
                "memory": [
                    {"address": 0x1000, "bytes": "0102"},
                    {"address": 0x1001, "bytes": "03"},
                ],
            },
            {**params, "registers": {"lr": True}},
            {**params, "include_stack": 1},
            {**params, "cached_cpuid": True},
            {**params, "cached_cpuid": -1},
            {**params, "cached_cpuid": 2**32},
            {**params, "cached_cpuid": None},
            {**params, "extra": True},
        ):
            with pytest.raises(ValueError):
                await server._dispatch("diagnostics.decode_fault", invalid)
        assert len(agent.calls) == 3

    asyncio.run(exercise())


def test_analyze_address_rpc_validates_before_dispatch(tmp_path: Path) -> None:
    """Only a validated integer address is embedded in the fixed GDB-side analysis call."""
    server, _ = _server(tmp_path)

    class AnalyzeMiSession(FakeMiSession):
        async def console(self, command: str, timeout: float = 30.0) -> MiResult:
            self.calls.append(("console", command, timeout))
            return MiResult(
                "done", "done", ('PYGDBSERVER_ANALYZE_ADDRESS_JSON:{"address":"0x8000134"}',)
            )

    agent = AnalyzeMiSession()
    server.mi = agent  # type: ignore[assignment]

    async def exercise() -> None:
        result, _ = await server._dispatch(
            "analyze.address", {"address": 0x08000134, "timeout": 12}
        )
        assert result == {"address": "0x8000134"}
        assert agent.calls[0][2] == 12
        assert "analyze_address_request" in agent.calls[0][1]
        assert repr(0x08000134) in agent.calls[0][1]
        for invalid in (
            {},
            {"address": "0x10"},
            {"address": True},
            {"address": -1},
            {"address": 2**64},
            {"address": 1.0},
            {"address": None},
            {"address": 1, "extra": True},
        ):
            with pytest.raises(ValueError):
                await server._dispatch("analyze.address", invalid)
        assert len(agent.calls) == 1

    asyncio.run(exercise())


def test_firmware_identity_rpc_validates_before_dispatch(tmp_path: Path) -> None:
    """The identity check takes no parameters and runs the fixed GDB-side function."""
    server, _ = _server(tmp_path)

    class FirmwareMiSession(FakeMiSession):
        async def console(self, command: str, timeout: float = 30.0) -> MiResult:
            self.calls.append(("console", command, timeout))
            return MiResult(
                "done",
                "done",
                ('PYGDBSERVER_FIRMWARE_IDENTITY_JSON:{"verdict":"confirmed"}',),
            )

    agent = FirmwareMiSession()
    server.mi = agent  # type: ignore[assignment]

    async def exercise() -> None:
        result, _ = await server._dispatch("analyze.firmware_identity", {"timeout": 45})
        assert result == {"verdict": "confirmed"}
        assert agent.calls[0][2] == 45
        assert "firmware_identity_check_request" in agent.calls[0][1]
        for invalid in ({"address": 1}, {"timeout": 30, "extra": True}):
            with pytest.raises(ValueError):
                await server._dispatch("analyze.firmware_identity", invalid)
        assert len(agent.calls) == 1

    asyncio.run(exercise())


def test_core_rpc_returns_structured_metadata(tmp_path: Path) -> None:
    """CLI and dedicated RPC select through the same GDB-side runtime."""
    core = {
        "id": 1,
        "name": "rp2350.cm1",
        "selected": True,
        "endpoint": "localhost:3333",
        "inferior": 1,
        "thread": 2,
    }

    class CoreMiSession(FakeMiSession):
        async def console(self, command: str, timeout: float = 30.0) -> MiResult:
            self.calls.append(("console", command, timeout))
            data = {"cores": [core]} if "CORES.list()" in command else {"core": core}
            return MiResult("done", "done", ("PYGDBSERVER_CORE_JSON:" + json.dumps(data),))

    async def exercise() -> None:
        server, _ = _server(tmp_path)
        server.mi = CoreMiSession()  # type: ignore[assignment]
        for method, params, key in (
            ("target.cores", {}, "cores"),
            ("target.core", {}, "core"),
            ("target.select_core", {"core": 1, "timeout": 7}, "core"),
        ):
            response, _ = await server.handle_rpc_message(
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
            )
            assert response is not None
            assert response["result"][key] == ([core] if key == "cores" else core)
        calls = server.mi.calls
        assert "CORES.list()" in calls[0][1]
        assert "CORES.current()" in calls[1][1]
        assert "CORES.select(1)" in calls[2][1]
        assert calls[2][2] == 7

    asyncio.run(exercise())


@pytest.mark.parametrize("value", [-1, True, "1", 1.5, None])
def test_core_rpc_rejects_invalid_identifiers(tmp_path: Path, value: Any) -> None:
    """Invalid core identifiers never enter a GDB Python expression."""
    server, fake_mi = _server(tmp_path)
    response, _ = asyncio.run(
        server.handle_rpc_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "target.select_core",
                    "params": {"core": value},
                }
            )
        )
    )
    assert response is not None
    assert response["error"]["code"] == -32602
    assert not fake_mi.calls


def test_target_status_prefers_selected_physical_core(tmp_path: Path) -> None:
    """A core field on the first MI thread is not the selected physical CPU."""

    class CoreMiSession(FakeMiSession):
        async def execute(self, command: str, timeout: float = 30.0) -> MiResult:
            return MiResult(
                "done", 'done,threads=[{id="1",core="0",state="stopped"}],current-thread-id="2"', ()
            )

        async def console(self, command: str, timeout: float = 30.0) -> MiResult:
            return MiResult("done", "done", ('PYGDBSERVER_CORE_JSON:{"core":{"id":1}}',))

    server, _ = _server(tmp_path)
    server.mi = CoreMiSession()  # type: ignore[assignment]
    status = asyncio.run(server.target_status())
    assert status["core"] == "1"
    assert status["thread_id"] == "2"


def test_toolkit_commands_and_help_come_from_the_gdb_session(tmp_path: Path) -> None:
    """Toolkit command listing and help are read from the GDB-side session registry."""
    helps = [
        {"name": "lscpu", "summary": "Identify the core.", "usage": [], "notes": []},
        {
            "name": "svd",
            "summary": "Inspect registers.",
            "usage": [{"syntax": "svd load", "description": "Load the SVD"}],
            "notes": [],
        },
        {
            "name": "memmap",
            "summary": "Discover memory regions.",
            "usage": [{"syntax": "memmap discover --verify", "description": "Verify endpoints"}],
            "notes": ["Candidates are not physical capacities."],
        },
    ]

    class HelpMiSession(FakeMiSession):
        async def console(self, command: str, timeout: float = 30.0) -> MiResult:
            self.calls.append(("console", command, timeout))
            return MiResult("done", "done", ("PYGDBSERVER_TOOLKIT_HELP_JSON:" + json.dumps(helps),))

    async def exercise() -> list[dict[str, Any]]:
        server, _ = _server(tmp_path)
        server.mi = HelpMiSession()  # type: ignore[assignment]
        responses = []
        for identifier, method, params in (
            (1, "toolkit.commands", {}),
            (2, "toolkit.help", {}),
            (3, "toolkit.help", {"command": "svd"}),
            (4, "toolkit.help", {"command": "unknown"}),
            (5, "toolkit.help", {"command": "memmap"}),
        ):
            response, _ = await server.handle_rpc_message(
                json.dumps({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params})
            )
            assert response is not None
            responses.append(response)
        return responses

    listing, all_help, svd_help, unknown, memmap_help = asyncio.run(exercise())

    assert listing["result"]["commands"] == [
        {"name": "lscpu", "summary": "Identify the core."},
        {"name": "svd", "summary": "Inspect registers."},
        {"name": "memmap", "summary": "Discover memory regions."},
    ]
    assert all_help["result"]["commands"] == helps
    assert svd_help["result"]["commands"] == [helps[1]]
    assert unknown["error"]["code"] == -32602
    assert memmap_help["result"]["commands"] == [helps[2]]


def test_shutdown_acknowledges_before_stopping_gdb_and_ocd(tmp_path: Path) -> None:
    """Shutdown sends its JSON-RPC result before stopping both managed processes."""

    class ManagedStop:
        def __init__(self, name: str, stopped: list[str]) -> None:
            self.name = name
            self.stopped = stopped

        async def stop(self) -> None:
            self.stopped.append(self.name)

    async def exercise() -> tuple[dict[str, Any], list[str]]:
        server = object.__new__(PyGdbServer)
        server.logs = LogStore(tmp_path)
        server._shutdown = asyncio.Event()
        server._websocket_server = None
        server.rtos_projects = RtosProjects(tmp_path)
        stopped: list[str] = []
        server.mi = ManagedStop("gdb", stopped)  # type: ignore[assignment]
        server.ocd = ManagedStop("ocd", stopped)  # type: ignore[assignment]
        server.core_ocds = {1: ManagedStop("ocd-core-1", stopped)}

        async with serve(server._handle_connection, "127.0.0.1", 0) as listener:
            port = listener.sockets[0].getsockname()[1]
            async with connect(f"ws://127.0.0.1:{port}") as websocket:
                await websocket.send(
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "server.shutdown"})
                )
                response = json.loads(await asyncio.wait_for(websocket.recv(), 1))
                await asyncio.wait_for(server._shutdown.wait(), 1)
        await server.stop()
        return response, stopped

    response, stopped = asyncio.run(exercise())

    assert response["result"] == {"stopping": True}
    assert stopped == ["gdb", "ocd-core-1", "ocd"]


@pytest.mark.skipif(shutil.which("gdb-multiarch") is None, reason="gdb-multiarch is unavailable")
def test_real_gdb_mi_handshake_and_command(tmp_path: Path) -> None:
    """The MI reader recognizes GDB's prompt and routes a tokenized command."""

    async def exercise() -> tuple[str, str]:
        logs = LogStore(tmp_path)
        session = MiSession("gdb-multiarch", (), logs)
        await session.start(timeout=5)
        try:
            result = await session.execute("-gdb-version")
            return session.interpreter, result.result_class
        finally:
            await session.stop()

    interpreter, result_class = asyncio.run(exercise())

    assert interpreter == "mi3"
    assert result_class == "done"
