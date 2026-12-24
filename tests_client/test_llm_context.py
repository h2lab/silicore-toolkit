# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""The client decodes ``target.context`` strictly before giving it to an agent."""

import asyncio
import copy
from typing import Any

import pytest

from silicore_dashboard.llm.context import (
    TargetContextError,
    fetch_target_context,
    parse_target_context,
)
from silicore_dashboard.llm.contracts import ContextFact, MemoryRegion
from silicore_dashboard.llm.instructions import agent_instructions
from silicore_dashboard.llm.tools import ToolCatalogue
from silicore_dashboard.rpc import JsonRpcClient, RpcError
from rpc_fakes import FakeRpcServer, RpcFailure


def _fact(value: str | None, source: str = "configuration") -> dict[str, Any]:
    return {
        "value": value,
        "source": source,
        "unavailable_reason": None if value is not None else "not declared",
    }


SNAPSHOT: dict[str, Any] = {
    "schema_version": 1,
    "context_id": "ctx-0123456789abcdef",
    "mcu": _fact("Raspberry Pi RP2350", "toolkit-discovery"),
    "revision": _fact(None),
    "architecture": _fact("arm", "architecture-probe"),
    "debug_transport": _fact("SWD"),
    "ocd": _fact("openocd (openocd)"),
    "core": _fact("rp2350.cm0 (id 0)", "debug-server"),
    "memory_map": {
        "regions": [
            {
                "start": 0x20000000,
                "end": 0x20082000,
                "kind": "ram",
                "source": "gdb-server",
                "name": "SRAM",
                "protection": "rw",
            },
            {"start": 0, "end": 0x4000, "kind": "rom", "source": "svd"},
        ],
        "source": "toolkit-discovery",
        "unavailable_reason": None,
    },
    "svd_file": _fact("/srv/rp2350.svd", "svd"),
    "future_field": {"ignored": True},
}


def _mutated(path: tuple[str | int, ...], value: Any) -> dict[str, Any]:
    payload = copy.deepcopy(SNAPSHOT)
    container: Any = payload
    for key in path[:-1]:
        container = container[key]
    if value is KeyError:
        del container[path[-1]]
    else:
        container[path[-1]] = value
    return payload


def test_valid_snapshot_is_decoded_with_provenance() -> None:
    """Every fact keeps its source; unknown facts keep their reason."""
    context = parse_target_context(SNAPSHOT)

    assert context.context_id == "ctx-0123456789abcdef"
    assert context.mcu == ContextFact("Raspberry Pi RP2350", "toolkit-discovery")
    assert context.revision == ContextFact(None, "configuration", "not declared")
    assert context.debug_transport.value == "SWD"
    assert context.memory_map.regions == (
        MemoryRegion(0x20000000, 0x20082000, "ram", "gdb-server", "SRAM", "rw"),
        MemoryRegion(0, 0x4000, "rom", "svd"),
    )
    assert context.svd_file.value == "/srv/rp2350.svd"


def test_unavailable_memory_map_is_decoded() -> None:
    """A missing map stays distinct from an empty one."""
    payload = _mutated(
        ("memory_map",),
        {"regions": [], "source": "toolkit-discovery", "unavailable_reason": "run memmap"},
    )
    memory_map = parse_target_context(payload).memory_map
    assert memory_map.regions == ()
    assert memory_map.unavailable_reason == "run memmap"


def test_cpuid_is_disclosed_and_older_server_is_explicitly_unavailable() -> None:
    """A known CPUID reaches the agent, but old servers remain compatible."""
    context = parse_target_context({**SNAPSHOT, "cpuid": _fact("0x410FC240", "architecture-probe")})
    assert context.cpuid == ContextFact("0x410FC240", "architecture-probe")
    assert '"cpuid": {"value": "0x410FC240"' in agent_instructions(context)
    older = parse_target_context(SNAPSHOT)
    assert older.cpuid == ContextFact(None, "target.context", "server did not report CPUID")


def test_core_model_is_disclosed_and_older_server_is_explicitly_unavailable() -> None:
    context = parse_target_context(
        {**SNAPSHOT, "core_model": _fact("Cortex-M33", "architecture-probe")}
    )
    assert context.core_model == ContextFact("Cortex-M33", "architecture-probe")
    assert '"core_model": {"value": "Cortex-M33"' in agent_instructions(context)
    assert parse_target_context(SNAPSHOT).core_model == ContextFact(
        None, "target.context", "server did not report core model"
    )


def test_svd_file_digest_survives_target_context_parsing() -> None:
    digest = "a" * 64
    context = parse_target_context(
        {**SNAPSHOT, "svd_file_sha256": _fact(digest, "svd-file-at-capture")}
    )
    assert context.svd_file_sha256 == ContextFact(digest, "svd-file-at-capture")
    assert parse_target_context(SNAPSHOT).svd_file_sha256.unavailable_reason


def test_documentary_evidence_guidance_requires_knowledge_tools() -> None:
    context = parse_target_context(SNAPSHOT)
    disabled = agent_instructions(context, tools=ToolCatalogue().definitions())
    enabled = agent_instructions(context, tools=ToolCatalogue(include_knowledge=True).definitions())
    assert "Cite the document, section and page" not in disabled
    assert "Cite the document, section and page" in enabled
    assert "section titles are not section text" in enabled
    assert "Identify incomplete or missing evidence" in enabled


def test_instructions_distinguish_independent_and_dependent_calls() -> None:
    instructions = agent_instructions(parse_target_context(SNAPSHOT))
    assert "propose independent calls with known arguments together" in instructions
    assert "do not guess arguments that depend on earlier results" in instructions
    assert "entire plan remains subject to local validation and approval" in instructions


@pytest.mark.parametrize("order", ["little", "big"])
def test_gdb_byte_order_is_disclosed_with_provenance(order: str) -> None:
    context = parse_target_context({**SNAPSHOT, "gdb_byte_order": _fact(order, "gdb")})
    assert context.gdb_byte_order == ContextFact(order, "gdb")
    assert f'"gdb_byte_order": {{"value": "{order}"' in agent_instructions(context)
    older = parse_target_context(SNAPSHOT)
    assert older.gdb_byte_order == ContextFact(
        None, "target.context", "server did not report GDB byte order"
    )


@pytest.mark.parametrize(
    "payload,message",
    [
        ([], "must be an object"),
        (_mutated(("schema_version",), 2), "schema version"),
        (_mutated(("schema_version",), True), "schema version"),
        (_mutated(("schema_version",), KeyError), "schema version"),
        (_mutated(("context_id",), ""), "ID"),
        (_mutated(("context_id",), 3), "context_id"),
        (_mutated(("mcu",), KeyError), "mcu must be an object"),
        (_mutated(("ocd", "source"), ""), "ocd"),
        (_mutated(("ocd", "value"), 7), "ocd.value"),
        (_mutated(("core", "unavailable_reason"), "contradiction"), "core"),
        ({**SNAPSHOT, "cpuid": {"value": "0x410FC240"}}, "cpuid"),
        ({**SNAPSHOT, "core_model": {"value": "Cortex-M33"}}, "core_model"),
        ({**SNAPSHOT, "gdb_byte_order": _fact("middle", "gdb")}, "GDB byte order"),
        ({**SNAPSHOT, "gdb_byte_order": {"value": "little"}}, "gdb_byte_order"),
        (_mutated(("memory_map",), None), "memory_map must be an object"),
        (_mutated(("memory_map", "regions"), {}), "regions must be an array"),
        (_mutated(("memory_map", "regions", 0, "start"), True), "start"),
        (_mutated(("memory_map", "regions", 0, "end"), "0x10"), "end"),
        (_mutated(("memory_map", "regions", 1, "end"), 0), r"regions\[1\]"),
        (_mutated(("memory_map", "regions", 0, "name"), 1), "name"),
        (_mutated(("memory_map", "unavailable_reason"), "stale"), "memory_map"),
        (_mutated(("memory_map", "source"), None), "memory_map.source"),
    ],
)
def test_malformed_snapshots_are_rejected(payload: object, message: str) -> None:
    """The agent never receives a partially trusted or ambiguous context."""
    with pytest.raises(TargetContextError, match=message):
        parse_target_context(payload)


def test_fetch_requests_target_context_through_the_real_client() -> None:
    """The snapshot travels through JSON-RPC with the collection timeout."""

    async def exercise() -> tuple[Any, list[tuple[str, dict[str, Any]]]]:
        async with FakeRpcServer({"target.context": SNAPSHOT}) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            try:
                context = await fetch_target_context(client, timeout=4)
            finally:
                await client.close()
        return context, server.requests

    context, requests = asyncio.run(exercise())

    assert context.ocd.value == "openocd (openocd)"
    assert requests == [("target.context", {"timeout": 4})]


def test_fetch_propagates_server_errors_and_rejects_malformed_results() -> None:
    """Transport errors and schema errors are distinct failures."""

    async def exercise(response: Any) -> None:
        async with FakeRpcServer({"target.context": response}) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            try:
                await fetch_target_context(client)
            finally:
                await client.close()

    with pytest.raises(RpcError):
        asyncio.run(exercise(RpcFailure(-32000, "GDB is not running")))
    with pytest.raises(TargetContextError):
        asyncio.run(exercise({"schema_version": 1}))
