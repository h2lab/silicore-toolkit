# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Expand selected-core inspection into ordinary gateway operations."""

from dataclasses import dataclass
import json
from uuid import NAMESPACE_OID, uuid5

from ..contracts import ActionPlan, PlannedAction, ToolCall, ToolResult
from ..tools import ToolCatalogue
from .fault import fault_children
from .investigation import peripheral_children


def bound_disclosed_core_result(result: ToolResult, limit: int) -> ToolResult:
    """Keep the masked composite envelope within its disclosure limit."""
    if len(result.content.encode("utf-8")) <= limit:
        return result
    try:
        document = json.loads(result.content)
    except json.JSONDecodeError:
        document = None
    if isinstance(document, dict) and isinstance(document.get("result"), dict):
        operations = document["result"].get("operations")
        if isinstance(operations, list) and all(isinstance(item, dict) for item in operations):
            document["truncated"] = True
            for item in reversed(operations):
                if "observation" in item:
                    del item["observation"]
                    item["observation_omitted"] = True
                content = json.dumps(document, ensure_ascii=True)
                if len(content.encode("ascii")) <= limit:
                    return ToolResult(result.call_id, content, result.is_error)
    return ToolResult(
        result.call_id,
        json.dumps({"error": "composite result exceeds the disclosure limit after masking"}),
        is_error=True,
    )


@dataclass(frozen=True)
class CompositeGroup:
    """Relate a model-facing call to its expanded operations."""

    parent: str
    children: tuple[ToolCall, ...]
    summary_json: str = "{}"


@dataclass(frozen=True)
class CompositePlan:
    """Expanded plan and the correlation needed to reconstruct model-facing results."""

    original: ActionPlan
    expanded: ActionPlan
    groups: tuple[CompositeGroup, ...]

    def parent_id(self, call_id: str | None) -> str | None:
        """Map an in-flight internal call back to the model's call ID."""
        for group in self.groups:
            if any(call.call_id == call_id for call in group.children):
                return group.parent
        return call_id

    def results(
        self, results: tuple[ToolResult, ...], limit: int, interruption: str | None = None
    ) -> tuple[ToolResult, ...]:
        """Aggregate completed children, explicitly marking partial and omitted results."""
        by_id = {result.call_id: result for result in results}
        groups = {group.parent: group for group in self.groups}
        output: list[ToolResult] = []
        for step in self.original.steps:
            group = groups.get(step.call.call_id)
            if group is None:
                result = by_id.get(step.call.call_id)
                if result is not None:
                    output.append(result)
                continue
            completed = [
                (call, by_id[call.call_id]) for call in group.children if call.call_id in by_id
            ]
            if not completed:
                continue
            complete = len(completed) == len(group.children) and not any(
                result.is_error for _, result in completed
            )
            operations: list[dict[str, object]] = []
            truncated = False
            summary: dict[str, object] = {
                **json.loads(group.summary_json),
                "complete": complete,
                "operations": operations,
            }
            if not complete and interruption is not None:
                summary["interruption"] = interruption[:1024]
                if len(interruption) > 1024:
                    summary["interruption_truncated"] = True
            for call, result in completed:
                item: dict[str, object] = {
                    "call_id": call.call_id,
                    "tool": call.name,
                    "is_error": result.is_error,
                    "observation": json.loads(result.content),
                }
                operations.append(item)
                candidate = {"result": summary, "truncated": truncated}
                if len(json.dumps(candidate, ensure_ascii=True).encode("ascii")) > limit:
                    item.pop("observation")
                    item["observation_omitted"] = True
                    truncated = True
            content = json.dumps({"result": summary, "truncated": truncated}, ensure_ascii=True)
            if len(content.encode("ascii")) > limit:
                raise ValueError("composite result metadata exceeds its size limit")
            output.append(ToolResult(group.parent, content, is_error=not complete))
        return tuple(output)


def expand_composite_plan(plan: ActionPlan, catalogue: ToolCatalogue) -> CompositePlan | None:
    """Validate calls and expand investigations before policy assessment and approval."""
    if not any(
        step.call.name in ("inspect_core", "inspect_fault", "investigate_peripheral")
        or (
            step.call.name == "investigate_function"
            and isinstance(step.call.arguments, dict)
            and step.call.arguments.get("analysis_mode") == "dynamic"
        )
        or (
            step.call.name == "target_inspect"
            and isinstance(step.call.arguments, dict)
            and step.call.arguments.get("operation") in ("core", "fault")
        )
        for step in plan.steps
    ):
        return None
    calls = tuple(catalogue.prepare(step.call) for step in plan.steps)
    used = {step.call.call_id for step in plan.steps}
    expanded: list[PlannedAction] = []
    groups: list[CompositeGroup] = []
    for step, prepared in zip(plan.steps, calls):
        if prepared.name == "investigate_peripheral":
            peripheral = peripheral_children(plan, prepared, used, catalogue)
            expanded.extend(PlannedAction(child, step.purpose) for child in peripheral)
            arguments = prepared.tool_call().arguments
            groups.append(
                CompositeGroup(
                    step.call.call_id,
                    peripheral,
                    json.dumps(
                        {
                            "peripheral": arguments["peripheral"],
                            "analysis_mode": arguments["analysis_mode"],
                            "requested_evidence": {
                                "svd": arguments["include_svd"],
                                "firmware_usage": arguments["include_firmware_usage"],
                                "technical_documents": arguments["include_datasheet"],
                                "register_values": arguments["include_register_values"],
                            },
                            "sections": {
                                "svd_and_register_state": "inspect_peripheral",
                                "firmware_configuration_evidence": "investigation_firmware",
                                "operation_and_documentation": "knowledge_search",
                            },
                            "note": "Interpret only the returned evidence. Metadata and source "
                            "references do not establish actual hardware state. "
                            "Document passages require device applicability verification.",
                        }
                    ),
                )
            )
            continue
        if (
            prepared.name == "investigate_function"
            and prepared.tool_call().arguments["analysis_mode"] == "dynamic"
        ):
            arguments = prepared.tool_call().arguments
            function_children: list[ToolCall] = []
            for name in ("investigate_function", "target_status", "register_values"):
                child_id = f"composite-{uuid5(NAMESPACE_OID, f'{plan.plan_id}:{step.call.call_id}:{name}').hex}"
                while child_id in used:
                    child_id += "-"
                used.add(child_id)
                params = (
                    {**arguments, "analysis_mode": "static"}
                    if name == "investigate_function"
                    else {"timeout": arguments["timeout"]}
                )
                child = ToolCall(child_id, name, params)
                function_children.append(child)
                expanded.append(PlannedAction(child, step.purpose))
            groups.append(
                CompositeGroup(
                    step.call.call_id,
                    tuple(function_children),
                    json.dumps(
                        {
                            "analysis_mode": "dynamic",
                            "note": "Stopped-target snapshot only, not a function execution "
                            "trace or proof that this function is active.",
                        }
                    ),
                )
            )
            continue
        if prepared.name == "inspect_fault":
            fault = fault_children(plan, prepared, used)
            ranges = prepared.tool_call().arguments["ranges"]
            assert isinstance(ranges, list)
            range_index = 0
            for child in fault:
                purpose = step.purpose
                if child.name == "memory_read":
                    item = ranges[range_index]
                    assert isinstance(item, dict)
                    purpose = f"{purpose} (fault {item['role']} capture)"
                    range_index += 1
                expanded.append(PlannedAction(child, purpose))
            groups.append(CompositeGroup(step.call.call_id, fault))
            continue
        if prepared.name != "inspect_core":
            expanded.append(step)
            continue
        arguments = prepared.tool_call().arguments
        names = ["target_core"]
        if arguments["include_register_names"] is True:
            names.append("register_names")
        if arguments["include_register_values"] is True:
            names.append("register_values")
        children: list[ToolCall] = []
        for name in names:
            child_id = f"composite-{uuid5(NAMESPACE_OID, f'{plan.plan_id}:{step.call.call_id}:{name}').hex}"
            while child_id in used:
                child_id += "-"
            used.add(child_id)
            child = ToolCall(child_id, name, {"timeout": arguments["timeout"]})
            children.append(child)
            expanded.append(PlannedAction(child, step.purpose))
        groups.append(CompositeGroup(step.call.call_id, tuple(children)))
    return CompositePlan(
        plan,
        ActionPlan(plan.plan_id, plan.target_context_id, plan.rationale, tuple(expanded)),
        tuple(groups),
    )
