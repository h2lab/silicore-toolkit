# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Investigation expansion into existing, individually policy-controlled operations."""

import json
from uuid import NAMESPACE_OID, uuid5

from ..contracts import ActionPlan, JsonObject, JsonValue, ToolCall
from ..tools import PreparedCall, ToolCatalogue

MAX_INVESTIGATION_BYTES = 48 * 1024


def peripheral_children(
    plan: ActionPlan, call: PreparedCall, used: set[str], catalogue: ToolCatalogue
) -> tuple[ToolCall, ...]:
    """Create metadata, firmware, document and optional prepared-register operations."""
    arguments = call.tool_call().arguments
    children: list[ToolCall] = []

    def add(name: str, suffix: str, params: JsonObject) -> None:
        identity = f"{plan.plan_id}:{call.call_id}:{suffix}"
        child_id = f"composite-{uuid5(NAMESPACE_OID, identity).hex}"
        while child_id in used:
            child_id += "-"
        used.add(child_id)
        children.append(ToolCall(child_id, name, {**params, "timeout": arguments["timeout"]}))

    if arguments["include_svd"] or arguments["include_register_values"]:
        selection: JsonObject = {
            "peripheral": arguments["peripheral"],
            "include_fields": arguments["include_svd"],
            "include_values": arguments["include_register_values"],
        }
        if arguments.get("registers"):
            selection["registers"] = arguments["registers"]
        add("inspect_peripheral", "svd", selection)
    if arguments["include_firmware_usage"]:
        firmware: JsonObject = {"peripheral": arguments["peripheral"]}
        if "file" in arguments:
            firmware["file"] = arguments["file"]
        add("investigation_firmware", "firmware", firmware)
    if arguments["include_datasheet"]:
        if any(tool.name == "knowledge_search" for tool in catalogue.definitions()):
            add(
                "knowledge_search",
                "documents",
                {
                    "query": f"{arguments['peripheral']} operation configuration registers errata",
                    "limit": 8,
                },
            )
        else:
            add(
                "investigation_unavailable",
                "documents",
                {
                    "section": "technical_documents",
                    "reason": "technical knowledge service is not configured",
                },
            )
    if not children:
        add(
            "investigation_unavailable",
            "empty",
            {
                "section": "investigation",
                "reason": "no evidence source was requested",
            },
        )
    return tuple(children)


def bound_sheet(sheet: JsonObject) -> JsonObject:
    """Keep technical sheets structured rather than replacing them with a JSON preview."""
    omitted: list[JsonValue] = []
    sheet["omitted_evidence"] = omitted

    def fits() -> bool:
        return len(json.dumps(sheet, ensure_ascii=True).encode("ascii")) <= MAX_INVESTIGATION_BYTES

    if fits():
        return sheet
    source = sheet.get("source")
    if isinstance(source, dict):
        for key in ("snippets", "search"):
            if key in source:
                source.pop(key)
                omitted.append(f"source.{key}")
                sheet["truncated"] = True
                if fits():
                    return sheet
    for key in ("operation", "dependencies"):
        if key in sheet:
            sheet.pop(key)
            omitted.append(key)
            sheet["truncated"] = True
            if fits():
                return sheet
    raise ValueError("investigation sheet metadata exceeds its result size limit")
