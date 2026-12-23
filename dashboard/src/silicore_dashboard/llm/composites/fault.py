# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Expand fault inspection into explicit reads and a capture-only decode."""

from uuid import NAMESPACE_OID, uuid5
import json
import re

from ..contracts import ActionPlan, JsonObject, JsonValue, TargetContext, ToolCall, ToolResult
from ..memory import memory_bytes
from ..tools import PreparedCall, ToolValidationError


def fault_children(plan: ActionPlan, call: PreparedCall, used: set[str]) -> tuple[ToolCall, ...]:
    """Build deterministic, non-colliding children without accessing the target."""
    arguments = call.tool_call().arguments
    children: list[ToolCall] = []

    def add(name: str, suffix: str, params: JsonObject) -> str:
        identity = f"{plan.plan_id}:{call.call_id}:{suffix}"
        child_id = f"composite-{uuid5(NAMESPACE_OID, identity).hex}"
        while child_id in used:
            child_id += "-"
        used.add(child_id)
        children.append(ToolCall(child_id, name, params))
        return child_id

    registers = arguments.get("registers", [])
    ranges = arguments["ranges"]
    if not isinstance(registers, list) or not isinstance(ranges, list):
        raise ToolValidationError("invalid fault capture inputs")
    source: str | None = None
    if registers:
        source = add(
            "diagnostic_registers",
            "registers",
            {"names": registers, "timeout": arguments["timeout"]},
        )
    memory_sources: list[JsonValue] = []
    for index, item in enumerate(ranges):
        if not isinstance(item, dict):
            raise ToolValidationError("invalid fault capture range")
        memory_sources.append(
            add(
                "memory_read",
                f"memory-{index}",
                {
                    "address": item["address"],
                    "length": item["length"],
                    "timeout": arguments["timeout"],
                },
            )
        )
    decode: JsonObject = {
        "memory_sources": memory_sources,
        "include_stack": arguments["include_stack"],
        "include_decoded_info": arguments["include_decoded_info"],
        "use_cached_cpuid": arguments["use_cached_cpuid"],
        "timeout": arguments["timeout"],
    }
    if source is not None:
        decode["register_source"] = source
    add("fault_decode", "decode", decode)
    return tuple(children)


def cached_cpuid(context: TargetContext) -> int:
    """Validate the context's explicitly reusable architecture-probe observation."""
    fact = context.cpuid
    if (
        fact.value is None
        or fact.source != "architecture-probe"
        or re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", fact.value) is None
    ):
        raise ValueError(
            f"cached CPUID unavailable or invalid: {fact.unavailable_reason or fact.source}"
        )
    return int(fact.value, 16)


def register_values(response: object, names: object) -> dict[str, int]:
    """Validate a register response and extract only values actually available."""
    if not isinstance(response, dict) or set(response) != {"registers"}:
        raise ValueError("malformed diagnostic register response")
    entries = response["registers"]
    if not isinstance(names, list) or not isinstance(entries, list) or len(entries) != len(names):
        raise ValueError("diagnostic register response does not match the selection")
    values: dict[str, int] = {}
    for name, entry in zip(names, entries):
        if (
            not isinstance(name, str)
            or not isinstance(entry, dict)
            or set(entry) != {"name", "value", "unavailable_reason"}
            or entry["name"] != name
        ):
            raise ValueError("malformed diagnostic register response")
        value, reason = entry["value"], entry["unavailable_reason"]
        if value is None:
            if not isinstance(reason, str) or not reason:
                raise ValueError("missing register value has no explanation")
        elif (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not -(2**64) <= value < 2**64
            or reason is not None
        ):
            raise ValueError("invalid diagnostic register value")
        else:
            values[name] = value
    return values


def decode_arguments(
    decode: PreparedCall,
    calls: tuple[PreparedCall, ...],
    results: list[ToolResult],
    context: TargetContext,
) -> JsonObject:
    """Assemble a decoder request exclusively from earlier validated observations."""
    arguments = decode.tool_call().arguments
    by_id = {call.call_id: call for call in calls}
    observations = {result.call_id: result for result in results}

    def observation(source: str, expected: str) -> object:
        call, result = by_id.get(source), observations.get(source)
        if call is None or call.name != expected or result is None or result.is_error:
            raise ValueError("fault capture source is missing or invalid")
        document = json.loads(result.content)
        if not isinstance(document, dict) or document.get("truncated") is not False:
            raise ValueError("fault capture source was truncated or malformed")
        return document.get("result")

    sources = arguments["memory_sources"]
    if not isinstance(sources, list) or not all(isinstance(source, str) for source in sources):
        raise ValueError("invalid fault capture sources")
    memory: list[JsonValue] = []
    for source in sources:
        assert isinstance(source, str)
        data_response = observation(source, "memory_read")
        call_args = by_id[source].tool_call().arguments
        address, length = call_args["address"], call_args["length"]
        if not isinstance(address, int) or not isinstance(length, int):
            raise ValueError("invalid fault capture memory bounds")
        data = memory_bytes(data_response, address, length)
        memory.append({"address": address, "bytes": data.hex()})
    registers: JsonObject = {}
    source = arguments.get("register_source")
    if source is not None:
        if not isinstance(source, str):
            raise ValueError("invalid register capture source")
        registers.update(
            register_values(
                observation(source, "diagnostic_registers"),
                by_id[source].tool_call().arguments["names"],
            )
        )
    params: JsonObject = {
        "memory": memory,
        "registers": registers,
        "architecture": context.architecture.value,
        "include_stack": arguments["include_stack"],
        "include_decoded_info": arguments["include_decoded_info"],
    }
    if arguments["use_cached_cpuid"]:
        params["cached_cpuid"] = cached_cpuid(context)
    return params
