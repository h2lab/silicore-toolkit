# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Compact black-box catalogue backed by the existing individually gated tools."""

from copy import deepcopy

from silicore_dashboard.llm.contracts import JsonObject, ToolCall, ToolDefinition

_OPERATIONS = {
    "target_observe": {
        "context": "target_context",
        "status": "target_status",
        "cores": "target_cores",
        "core": "target_core",
    },
    "target_inspect": {
        "peripheral": "svd_peripherals",
        "register_names": "register_names",
        "register_values": "register_values",
        "core": "inspect_core",
    },
    "target_command": {
        "toolkit": "toolkit_command",
        "gdb": "gdb_command",
        "ocd": "ocd_command",
        "mi": "mi_command",
    },
}


def compact_catalogue(definitions: tuple[ToolDefinition, ...]) -> tuple[ToolDefinition, ...]:
    """Replace individually advertised target tools with compact operation groups."""
    by_name = {definition.name: definition for definition in definitions}

    def parameter(tool: str, name: str) -> JsonObject:
        properties = by_name[tool].input_schema.get("properties")
        if not isinstance(properties, dict):
            raise ValueError(f"{tool} has no {name} schema")
        value = properties.get(name)
        if not isinstance(value, dict):
            raise ValueError(f"{tool} has no {name} schema")
        return deepcopy(value)

    def schema(
        name: str, description: str, extra: JsonObject, required: list[str]
    ) -> ToolDefinition:
        return ToolDefinition(
            name,
            description,
            {
                "type": "object",
                "properties": {
                    "operation": {
                        "type": "string",
                        "enum": list(_OPERATIONS[name]),
                        "description": "Select exactly one operation.",
                    },
                    **extra,
                    "timeout": parameter("target_context", "timeout"),
                },
                "required": ["operation", *required],
                "additionalProperties": False,
            },
        )

    groups = {
        "target_observe": schema(
            "target_observe",
            "Observe one target context, execution status, core list or selected core. "
            "These are separate live status queries, not memory reads.",
            {},
            [],
        ),
        "target_inspect": schema(
            "target_inspect",
            "Inspect SVD peripheral metadata or GDB register names or values. "
            "Use core for the selected core and optional register names and values. "
            "Register values require approval. SVD metadata does not read peripheral memory.",
            {
                "peripheral": parameter("svd_peripherals", "peripheral"),
                "include_register_names": {
                    "type": "boolean",
                    "description": "Include register names for core; defaults to true.",
                    "default": True,
                },
                "include_register_values": {
                    "type": "boolean",
                    "description": "Include register values for core; requires approval.",
                    "default": False,
                },
            },
            [],
        ),
        "target_command": schema(
            "target_command",
            "Execute one toolkit, GDB, OCD monitor or raw GDB/MI command. "
            "Arbitrary effects are possible; auditor approval is required.",
            {"command": parameter("toolkit_command", "command")},
            ["command"],
        ),
    }
    groups["target_inspect"].input_schema["allOf"] = [
        {
            "if": {"properties": {"operation": {"const": "peripheral"}}},
            "then": {"required": ["peripheral"]},
            "else": {"not": {"required": ["peripheral"]}},
        },
        {
            "if": {"properties": {"operation": {"const": "core"}}},
            "else": {
                "not": {
                    "anyOf": [
                        {"required": ["include_register_names"]},
                        {"required": ["include_register_values"]},
                    ]
                }
            },
        },
    ]
    reverse = {
        tool: group for group, operations in _OPERATIONS.items() for tool in operations.values()
    }
    emitted: set[str] = set()
    compact: list[ToolDefinition] = []
    for definition in definitions:
        group = reverse.get(definition.name)
        if group is None:
            compact.append(definition)
        elif group not in emitted:
            compact.append(groups[group])
            emitted.add(group)
    return tuple(compact)


def expand_call(call: ToolCall) -> ToolCall:
    """Map a grouped call to its exact existing tool, retaining its call ID.

    Raises
    ------
    ValueError
        If the selected operation or its arguments do not match the group.
    """
    operations = _OPERATIONS.get(call.name)
    if operations is None:
        return call
    arguments = call.arguments
    if not isinstance(arguments, dict) or not all(isinstance(key, str) for key in arguments):
        raise ValueError(f"{call.name} arguments must be an object with string keys")
    operation = arguments.get("operation")
    if not isinstance(operation, str) or operation not in operations:
        raise ValueError(f"invalid operation for {call.name}")
    allowed = {"operation", "timeout"}
    if call.name == "target_inspect" and operation == "peripheral":
        if "peripheral" not in arguments:
            raise ValueError("target_inspect peripheral operation requires a peripheral name or *")
        allowed.add("peripheral")
    if call.name == "target_inspect" and operation == "core":
        allowed.update(("include_register_names", "include_register_values"))
    if call.name == "target_command":
        allowed.add("command")
    unknown = set(arguments) - allowed
    if unknown:
        raise ValueError(f"invalid arguments for {call.name}: {', '.join(sorted(unknown))}")
    return ToolCall(
        call.call_id,
        operations[operation],
        {name: value for name, value in arguments.items() if name != "operation"},
    )
