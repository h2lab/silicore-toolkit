# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Tool schemas and strict validation share locally owned, fixed RPC routes."""

import json
import re
from typing import Any

from jsonschema import Draft202012Validator
import pytest

from silicore_dashboard.llm.contracts import ActionEffect, ToolCall
from silicore_dashboard.llm.tools import (
    MAX_COMMAND_CHARACTERS,
    MAX_MEMORY_READ_BYTES,
    ToolCatalogue,
    ToolValidationError,
)


@pytest.mark.parametrize(
    "name,arguments,method,params,effects",
    [
        ("target_context", {}, "target.context", {}, (ActionEffect.OBSERVE,)),
        ("target_status", {}, "target.status", {}, (ActionEffect.OBSERVE,)),
        ("target_cores", {}, "target.cores", {}, (ActionEffect.OBSERVE,)),
        ("target_core", {}, "target.core", {}, (ActionEffect.OBSERVE,)),
        (
            "workspace_erase",
            {"filename": "memory dump.bin"},
            "workspace.erase",
            {"filename": "memory dump.bin"},
            (ActionEffect.PERSISTENT_CHANGE,),
        ),
        (
            "workspace_erase",
            {"filename": "f" * 128},
            "workspace.erase",
            {"filename": "f" * 128},
            (ActionEffect.PERSISTENT_CHANGE,),
        ),
        (
            "target_select_core",
            {"core": 1},
            "target.select_core",
            {"core": 1},
            (ActionEffect.EXECUTION_CONTROL, ActionEffect.UNKNOWN),
        ),
        ("svd_peripherals", {}, "svd.peripherals", {}, (ActionEffect.OBSERVE,)),
        (
            "svd_peripherals",
            {"peripheral": "RCC"},
            "svd.peripherals",
            {},
            (ActionEffect.OBSERVE,),
        ),
        ("toolkit_commands", {}, "toolkit.commands", {}, (ActionEffect.OBSERVE,)),
        ("toolkit_help", {}, "toolkit.help", {}, (ActionEffect.OBSERVE,)),
        (
            "toolkit_help",
            {"command": "memmap"},
            "toolkit.help",
            {"command": "memmap"},
            (ActionEffect.OBSERVE,),
        ),
        (
            "register_names",
            {},
            "mi.execute",
            {"command": "-data-list-register-names"},
            (ActionEffect.OBSERVE,),
        ),
        (
            "register_values",
            {},
            "mi.execute",
            {"command": "-data-list-register-values x"},
            (ActionEffect.OBSERVE,),
        ),
        (
            "memory_read",
            {"address": 0x20000000, "length": 16},
            "mi.execute",
            {"command": "-data-read-memory-bytes 0x20000000 16"},
            (ActionEffect.READ_MEMORY,),
        ),
        (
            "analyze_address",
            {"address": 0x08000134},
            "analyze.address",
            {"address": 0x08000134},
            (ActionEffect.READ_MEMORY,),
        ),
        (
            "firmware_identity_check",
            {},
            "analyze.firmware_identity",
            {},
            (ActionEffect.READ_MEMORY,),
        ),
        (
            "investigate_fault",
            {},
            "command.execute",
            {"command": "fault_info"},
            (ActionEffect.READ_MEMORY,),
        ),
        (
            "toolkit_command",
            {"command": "svd list"},
            "command.execute",
            {"command": "svd list"},
            (ActionEffect.UNKNOWN,),
        ),
        (
            "gdb_command",
            {"command": "info registers"},
            "command.execute",
            {"command": "gdb info registers"},
            (ActionEffect.UNKNOWN,),
        ),
        (
            "ocd_command",
            {"command": "reset halt"},
            "command.execute",
            {"command": "monitor reset halt"},
            (ActionEffect.UNKNOWN,),
        ),
        (
            "mi_command",
            {"command": "-exec-continue"},
            "mi.execute",
            {"command": "-exec-continue"},
            (ActionEffect.UNKNOWN,),
        ),
    ],
)
def test_routes_and_effects_are_owned_by_the_catalogue(
    name: str,
    arguments: dict[str, Any],
    method: str,
    params: dict[str, Any],
    effects: tuple[ActionEffect, ...],
) -> None:
    """The model supplies arguments, never RPC methods, prefixes or effect classifications."""
    prepared = ToolCatalogue().prepare(ToolCall("call-1", name, arguments))
    assert prepared.call_id == "call-1"
    assert prepared.method == method
    assert prepared.effects == effects
    assert prepared.timeout == 30
    assert json.loads(prepared.params_json) == dict(params, timeout=30)
    assert prepared.tool_call().arguments == dict(arguments, timeout=30)


def test_definitions_and_prepared_calls_are_detached() -> None:
    """Mutating advertised schemas or proposed arguments cannot alter trusted routes."""
    catalogue = ToolCatalogue()
    definitions = catalogue.definitions()
    assert {"workspace_list", "workspace_upload", "workspace_download"} <= {
        definition.name for definition in definitions
    }
    assert len({definition.name for definition in definitions}) == len(definitions)
    assert all(not hasattr(definition, "handler") for definition in definitions)
    definitions[0].input_schema.clear()
    assert catalogue.definitions()[0].input_schema["type"] == "object"
    call = ToolCall("read", "memory_read", {"address": 0, "length": 4})
    prepared = catalogue.prepare(call)
    call.arguments["address"] = 100
    prepared.tool_call().arguments["length"] = 100
    assert json.loads(prepared.params_json)["command"] == "-data-read-memory-bytes 0x0 4"
    assert prepared.tool_call().arguments == {"address": 0, "length": 4, "timeout": 30}


def test_firmware_tools_are_optional_and_validate_exact_ranges() -> None:
    catalogue = ToolCatalogue(include_firmware=True)
    names = {item.name for item in catalogue.definitions(black_box=True)}
    assert {"firmware_dump_candidates", "firmware_dump_region"} <= names
    assert "firmware_dump_region" not in {item.name for item in ToolCatalogue().definitions()}
    arguments = {
        "context_token": "a" * 64,
        "region_index": 0,
        "address": "0x08000000",
        "length": 4,
    }
    assert catalogue.prepare(ToolCall("d", "firmware_dump_region", arguments)).effects == (
        ActionEffect.READ_MEMORY,
        ActionEffect.PERSISTENT_CHANGE,
    )
    for invalid in (
        {**arguments, "context_token": "invalid"},
        {**arguments, "address": "0xffffffffffffffff", "length": 2},
        {**arguments, "length": 0},
    ):
        with pytest.raises(ToolValidationError):
            catalogue.prepare(ToolCall("d", "firmware_dump_region", invalid))


def test_firmware_evidence_rejects_unsafe_provider_and_unbound_pages() -> None:
    catalogue = ToolCatalogue(include_firmware=True)
    args = {"image_id": "image-1", "provider": "fixture"}
    for invalid in (
        {**args, "provider": "../outside"},
        {**args, "offset": 1},
        {**args, "offset": 1, "snapshot": "not-a-token"},
        {**args, "view": "fabricated"},
    ):
        with pytest.raises(ToolValidationError):
            catalogue.prepare(ToolCall("e", "firmware_hardware_evidence", invalid))


def test_firmware_analysis_tools_require_an_enabled_provider() -> None:
    absent = ToolCatalogue(include_firmware=True)
    assert "firmware_list" in {item.name for item in absent.definitions(black_box=True)}
    assert "firmware_analyze" not in {item.name for item in absent.definitions(black_box=True)}
    catalogue = ToolCatalogue(include_firmware=True, include_firmware_analysis=True)
    definitions = {item.name: item for item in catalogue.definitions(black_box=True)}
    assert {"firmware_analyze", "firmware_functions", "firmware_decompile"} <= definitions.keys()
    arguments = {"image_id": "image-1"}
    prepared = catalogue.prepare(ToolCall("a", "firmware_analyze", arguments))
    assert prepared.timeout == 1000
    assert prepared.effects == (ActionEffect.PERSISTENT_CHANGE,)
    assert catalogue.prepare(ToolCall("a", "firmware_analyze", {**arguments, "timeout": 1800}))
    with pytest.raises(ToolValidationError):
        catalogue.prepare(ToolCall("a", "firmware_analyze", {**arguments, "timeout": 1801}))
    with pytest.raises(ToolValidationError):
        catalogue.prepare(ToolCall("d", "firmware_decompile", {**arguments, "address": "-1"}))


def test_dynamic_tool_is_independent_of_static_provider_and_validates_capture() -> None:
    catalogue = ToolCatalogue(include_firmware=True)
    assert "firmware_dynamic" in {item.name for item in catalogue.definitions(black_box=True)}
    assert "firmware_dynamic" not in {item.name for item in ToolCatalogue().definitions()}
    prepared = catalogue.prepare(
        ToolCall(
            "dynamic",
            "firmware_dynamic",
            {"image_id": "image-1", "mode": "target", "memory": ["0x1000:10"]},
        )
    )
    assert ActionEffect.READ_MEMORY in prepared.effects
    with pytest.raises(ToolValidationError):
        catalogue.prepare(ToolCall("dynamic", "firmware_dynamic", {"image_id": "image-1"}))
    with pytest.raises(ToolValidationError):
        catalogue.prepare(
            ToolCall(
                "dynamic",
                "firmware_dynamic",
                {"image_id": "image-1", "mode": "target", "memory": ["0xffffffff:10"]},
            )
        )


@pytest.mark.parametrize("black_box", [False, True])
def test_advertised_evidence_and_byte_order_guidance(black_box: bool) -> None:
    definitions = ToolCatalogue(include_knowledge=True).definitions(black_box=black_box)
    descriptions = {tool.name: tool.description for tool in definitions}
    assert (
        "a core name does not establish a device family filter" in descriptions["knowledge_search"]
    )
    assert "not section text" in descriptions["knowledge_get_document"]
    assert "does not prove hardware byte order" in descriptions["memory_read"]
    if black_box:
        assert "does not prove hardware byte order" in descriptions["target_inspect"]


def test_black_box_catalogue_reduces_schemas_without_removing_optional_tools() -> None:
    catalogue = ToolCatalogue(include_knowledge=True, include_skills=True)
    full = catalogue.definitions()
    compact = catalogue.definitions(black_box=True)
    names = {definition.name for definition in compact}
    assert {"target_observe", "target_inspect", "target_command", "memory_read"} <= names
    assert {"knowledge_search", "skill_list", "workspace_download"} <= names
    assert "target_status" not in names and "register_values" not in names
    assert len(compact) == len(full) - 8
    assert len(json.dumps([item.input_schema for item in compact])) < len(
        json.dumps([item.input_schema for item in full])
    )
    schemas = {item.name: item.input_schema for item in compact}
    assert Draft202012Validator(schemas["target_inspect"]).is_valid(
        {"operation": "peripheral", "peripheral": "RCC"}
    )
    assert not Draft202012Validator(schemas["target_inspect"]).is_valid({"operation": "peripheral"})
    assert not Draft202012Validator(schemas["target_inspect"]).is_valid(
        {"operation": "register_values", "peripheral": "RCC"}
    )
    description = next(tool.description for tool in compact if tool.name == "target_inspect")
    assert "CPU registers, not peripheral registers" in description
    assert "include_values=true" in description
    assert "include_fields=false" in description
    assert not Draft202012Validator(schemas["target_inspect"]).is_valid(
        {"operation": "peripheral_inspect", "peripheral": "RCC", "include_register_values": True}
    )


@pytest.mark.parametrize(
    ("group", "operation", "original", "arguments"),
    [
        ("target_observe", "context", "target_context", {}),
        ("target_observe", "status", "target_status", {}),
        ("target_observe", "cores", "target_cores", {}),
        ("target_observe", "core", "target_core", {}),
        ("target_inspect", "peripheral", "svd_peripherals", {"peripheral": "RCC"}),
        ("target_inspect", "register_names", "register_names", {}),
        ("target_inspect", "register_values", "register_values", {}),
        ("target_command", "toolkit", "toolkit_command", {"command": "help"}),
        ("target_command", "gdb", "gdb_command", {"command": "info registers"}),
        ("target_command", "ocd", "ocd_command", {"command": "halt"}),
        ("target_command", "mi", "mi_command", {"command": "-exec-interrupt"}),
    ],
)
def test_grouped_calls_normalize_to_original_tools(
    group: str, operation: str, original: str, arguments: dict[str, Any]
) -> None:
    catalogue = ToolCatalogue()
    grouped = catalogue.prepare(ToolCall("call", group, {"operation": operation, **arguments}))
    expected = catalogue.prepare(ToolCall("call", original, arguments))
    assert grouped == expected


@pytest.mark.parametrize(
    ("group", "arguments"),
    [
        ("target_observe", {}),
        ("target_observe", {"operation": "unknown"}),
        ("target_inspect", {"operation": "peripheral"}),
        ("target_inspect", {"operation": "register_values", "peripheral": "RCC"}),
        ("target_command", {"operation": "mi", "command": "continue"}),
        ("target_command", {"operation": "gdb", "command": "info", "method": "mi.execute"}),
    ],
)
def test_grouped_calls_reject_invalid_or_ambiguous_arguments(
    group: str, arguments: dict[str, Any]
) -> None:
    with pytest.raises(ToolValidationError):
        ToolCatalogue().prepare(ToolCall("call", group, arguments))


def test_knowledge_tools_are_opt_in_and_use_fixed_local_routes() -> None:
    """The read-only RAG tools appear only when configured and cannot name their own route."""
    definitions = ToolCatalogue(include_knowledge=True).definitions()
    schemas = {definition.name: definition.input_schema for definition in definitions}
    assert {"knowledge_search", "knowledge_get_document", "knowledge_get_section"} <= set(schemas)
    assert schemas["knowledge_search"]["properties"]["document_types"]["maxItems"] == 8
    description = schemas["knowledge_search"]["properties"]["document_types"]["description"]
    assert "reference-manual" in description and "reference_manual" not in description
    with pytest.raises(ToolValidationError, match="unknown tool"):
        ToolCatalogue().prepare(ToolCall("knowledge", "knowledge_search", {"query": "USART"}))
    with pytest.raises(ToolValidationError, match="invalid document_id"):
        ToolCatalogue(include_knowledge=True).prepare(
            ToolCall("knowledge", "knowledge_get_document", {"document_id": "../private"})
        )
    prepared = ToolCatalogue(include_knowledge=True).prepare(
        ToolCall(
            "knowledge",
            "knowledge_get_section",
            {
                "document_id": "stm32h743_rm_rev9",
                "section_id": "usart-status-register",
            },
        )
    )
    assert prepared.method == "knowledge.get_section"
    assert prepared.effects == (ActionEffect.OBSERVE,)


@pytest.mark.parametrize(
    "name,arguments",
    [
        ("server.shutdown", {}),
        ("workspace.upload", {"filename": "x"}),
        ("workspace_erase", {}),
        ("workspace_erase", {"filename": None}),
        ("workspace_erase", {"filename": ""}),
        ("workspace_erase", {"filename": "."}),
        ("workspace_erase", {"filename": ".."}),
        ("workspace_erase", {"filename": "../file"}),
        ("workspace_erase", {"filename": "sub/file"}),
        ("workspace_erase", {"filename": "sub\\file"}),
        ("workspace_erase", {"filename": "/tmp/file"}),
        ("workspace_erase", {"filename": "f" * 129}),
        ("workspace_erase", {"filename": "file\0"}),
        ("workspace_erase", {"filename": "file", "directory": "/tmp"}),
        ("workspace_erase", {"filename": "file", "approved": True}),
        ("workspace_download", {"filename": "../file"}),
        ("workspace_download", {"filename": "file", "directory": "/tmp"}),
        ("workspace_download", {"filename": "file", "offset": 1}),
        ("workspace_upload", {"filename": "file", "path": "/tmp/file"}),
        ("workspace_upload", {"filename": "file", "content": "é" * 8193}),
        ("target_context", {"method": "server.shutdown"}),
        ("target_context", {"effects": ["observe"]}),
        ("target_context", {1: "not a string key"}),
        ("target_context", []),
        ("target_context", {"timeout": True}),
        ("target_context", {"timeout": 0}),
        ("target_context", {"timeout": 300.001}),
        ("target_context", {"timeout": float("nan")}),
        ("target_context", {"timeout": float("inf")}),
        ("target_context", {"timeout": "30"}),
        ("target_select_core", {}),
        ("target_select_core", {"core": -1}),
        ("target_select_core", {"core": True}),
        ("target_select_core", {"core": 1.0}),
        ("memory_read", {"address": "20000000", "length": 4}),
        ("memory_read", {"address": "0x", "length": 4}),
        ("memory_read", {"address": "0x10000000000000000", "length": 1}),
        ("memory_read", {"address": "0xffffffffffffffff", "length": 2}),
        ("memory_read", {"address": "0x0\n", "length": 1}),
        ("memory_read", {"address": "0x0\r", "length": 1}),
        ("memory_read", {"address": "-0x1", "length": 1}),
        ("memory_read", {"address": "0x+1", "length": 1}),
        ("memory_read", {"address": " 0x10", "length": 1}),
        ("memory_read", {"address": -1, "length": 4}),
        ("memory_read", {"address": True, "length": 4}),
        ("memory_read", {"address": 0, "length": 0}),
        ("memory_read", {"address": 0, "length": MAX_MEMORY_READ_BYTES + 1}),
        ("memory_read", {"address": 0, "length": 1.0}),
        ("memory_read", {"address": 2**64 - 1, "length": 2}),
        ("memory_read", {"address": 2**64, "length": 1}),
        ("memory_read", {"address": 0, "length": 1, "command": "-exec-continue"}),
        ("analyze_address", {}),
        ("analyze_address", {"address": "0x"}),
        ("analyze_address", {"address": "0x10000000000000000"}),
        ("analyze_address", {"address": 2**64}),
        ("analyze_address", {"address": -1}),
        ("analyze_address", {"address": True}),
        ("analyze_address", {"address": 0x1000, "length": 4}),
        ("investigate_fault", {"command": "fault_info"}),
        ("investigate_fault", {"ranges": []}),
        ("gdb_command", {"command": ""}),
        ("gdb_command", {"command": " "}),
        ("gdb_command", {"command": "info registers\ncontinue"}),
        ("gdb_command", {"command": "info registers\n"}),
        ("ocd_command", {"command": "reset\rhalt"}),
        ("toolkit_command", {"command": "svd\0write"}),
        ("toolkit_command", {"command": "svd\x7flist"}),
        ("mi_command", {"command": "info registers"}),
        ("mi_command", {"command": "-exec-continue\n-exec-abort"}),
        ("toolkit_help", {"command": None}),
        ("toolkit_help", {"command": "x" * 129}),
        ("gdb_command", {"command": "x" * (MAX_COMMAND_CHARACTERS + 1)}),
    ],
)
def test_invalid_calls_are_rejected(name: str, arguments: Any) -> None:
    """Unknown tools, injected fields, invalid types and out-of-bounds inputs fail early."""
    with pytest.raises(ToolValidationError):
        ToolCatalogue().prepare(ToolCall("call-1", name, arguments))


def test_exact_numeric_and_command_boundaries() -> None:
    """Maximum read size, final 64-bit byte, command size and timeout boundaries are accepted."""
    catalogue = ToolCatalogue()
    for address, length in ((0, MAX_MEMORY_READ_BYTES), (2**64 - 1, 1)):
        prepared = catalogue.prepare(
            ToolCall("r", "memory_read", {"address": address, "length": length})
        )
        assert json.loads(prepared.params_json)["command"] == (
            f"-data-read-memory-bytes 0x{address:x} {length}"
        )
    for timeout in (0.001, 300):
        prepared = catalogue.prepare(
            ToolCall(
                "c", "gdb_command", {"command": "x" * MAX_COMMAND_CHARACTERS, "timeout": timeout}
            )
        )
        assert prepared.timeout == timeout
        assert json.loads(prepared.params_json)["timeout"] == timeout


@pytest.mark.parametrize(
    ("address", "expected"),
    [("0x08000000", 0x08000000), ("0XfF", 255), ("0xffffffffffffffff", 2**64 - 1)],
)
def test_hex_memory_addresses_are_normalized_before_policy_and_rpc(
    address: str, expected: int
) -> None:
    call = ToolCall("read", "memory_read", {"address": address, "length": 1})
    prepared = ToolCatalogue().prepare(call)
    assert prepared.tool_call().arguments["address"] == expected
    assert json.loads(prepared.params_json)["command"] == (
        f"-data-read-memory-bytes {expected:#x} 1"
    )
    assert call.arguments["address"] == address


def test_analyze_address_normalizes_hex_addresses_for_the_fixed_rpc_route() -> None:
    """The correlation tool shares the hexadecimal address domain of memory reads."""
    call = ToolCall("analyze", "analyze_address", {"address": "0x08000134"})
    prepared = ToolCatalogue().prepare(call)
    assert prepared.method == "analyze.address"
    assert prepared.effects == (ActionEffect.READ_MEMORY,)
    assert json.loads(prepared.params_json) == {"address": 0x08000134, "timeout": 30}
    assert prepared.tool_call().arguments["address"] == 0x08000134
    assert call.arguments["address"] == "0x08000134"


@pytest.mark.parametrize(
    ("address", "valid"),
    [
        ("0x08000000", True),
        ("0XfF", True),
        ("0xffffffffffffffff", True),
        (0, False),
        (2**64 - 1, False),
        ("0x0\n", False),
        ("0x0\r", False),
        ("0x", False),
        ("0x10000000000000000", False),
        ("42", False),
        (True, False),
        (-1, False),
    ],
)
def test_memory_address_schema_prefers_hexadecimal_strings(address: Any, valid: bool) -> None:
    definition = next(tool for tool in ToolCatalogue().definitions() if tool.name == "memory_read")
    validator = Draft202012Validator(definition.input_schema)
    assert validator.is_valid({"address": address, "length": 1}) is valid


def test_schema_describes_bounds_and_rejects_control_characters() -> None:
    """Advertised schemas contain the same primitive bounds and additional-field prohibition."""
    schemas = {
        definition.name: definition.input_schema for definition in ToolCatalogue().definitions()
    }
    schema = schemas["memory_read"]
    assert schema["additionalProperties"] is False
    assert schema["required"] == ["address", "length"]
    properties: Any = schema["properties"]
    assert properties["length"]["maximum"] == MAX_MEMORY_READ_BYTES
    assert properties["address"]["type"] == "string"
    assert re.fullmatch(properties["address"]["pattern"], "0x08000000")
    assert properties["timeout"]["minimum"] == 0.001
    assert properties["timeout"]["maximum"] == 300
    properties = schemas["gdb_command"]["properties"]
    assert properties["command"]["maxLength"] == MAX_COMMAND_CHARACTERS
    for command in ("info registers", "info registers\n", "a\0b", "  "):
        advertised_valid = (
            re.search(properties["command"]["pattern"], command) is not None
            and re.search(properties["command"]["not"]["pattern"], command) is None
        )
        try:
            ToolCatalogue().prepare(ToolCall("c", "gdb_command", {"command": command}))
        except ToolValidationError:
            assert not advertised_valid
        else:
            assert advertised_valid
