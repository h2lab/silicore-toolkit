# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Immutable, one-attempt auditor requests; never restored from conversation history."""

from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
import hashlib
import json
from uuid import uuid4

from .composites.core import expand_composite_plan
from .contracts import ActionPlan, PlannedAction, PolicyDecision, TargetContext
from .tools import ToolCatalogue


@dataclass(frozen=True)
class ApprovalResponse:
    """Auditor response bound to one request and its exact canonical payload."""

    request_id: str
    digest: str
    approved: bool


@dataclass(frozen=True)
class ApprovalRequest:
    """Detached display data containing plan, target, effects, risks and RPC arguments."""

    request_id: str
    digest: str
    payload_json: str

    def respond(self, *, approved: bool) -> ApprovalResponse:
        """Bind an explicit UI decision to this request, without granting replay rights."""
        return ApprovalResponse(self.request_id, self.digest, approved)


type AuditorApprover = Callable[[ApprovalRequest], Awaitable[ApprovalResponse]]


def create_approval_request(
    plan: ActionPlan,
    context: TargetContext,
    decision: PolicyDecision,
    *,
    knowledge_enabled: bool = False,
    skills_enabled: bool = False,
    firmware_enabled: bool = False,
    firmware_analysis_enabled: bool = False,
) -> ApprovalRequest:
    """Freeze the normalized plan, exact RPC routes, context and policy explanation."""
    catalogue = ToolCatalogue(
        include_knowledge=knowledge_enabled,
        include_skills=skills_enabled,
        include_firmware=firmware_enabled,
        include_firmware_analysis=firmware_analysis_enabled,
    )
    composite = expand_composite_plan(plan, catalogue)
    if composite is not None:
        plan = composite.expanded
    calls = tuple(catalogue.prepare(step.call) for step in plan.steps)
    normalized = ActionPlan(
        plan.plan_id,
        plan.target_context_id,
        plan.rationale,
        tuple(
            PlannedAction(call.tool_call(), step.purpose, call.effects)
            for call, step in zip(calls, plan.steps)
        ),
    )
    payload = {
        "plan": asdict(normalized),
        "context": asdict(context),
        "policy": asdict(decision),
        "rpc_calls": [
            {
                "call_id": call.call_id,
                "method": (
                    "diagnostics.decode_fault" if call.name == "fault_decode" else call.method
                ),
                "params": (
                    {
                        "memory_from_calls": call.tool_call().arguments["memory_sources"],
                        "registers_from_call": call.tool_call().arguments.get("register_source"),
                        "architecture_from_context": context.architecture.value,
                        "include_stack": call.tool_call().arguments["include_stack"],
                        "include_decoded_info": call.tool_call().arguments["include_decoded_info"],
                        "cached_cpuid_from_context": (
                            asdict(context.cpuid)
                            if call.tool_call().arguments["use_cached_cpuid"]
                            else None
                        ),
                        "note": "capture values are only known after the approved reads",
                    }
                    if call.name == "fault_decode"
                    else json.loads(call.params_json)
                ),
                "timeout": call.timeout,
            }
            for call in calls
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return ApprovalRequest(
        uuid4().hex, hashlib.sha256(encoded.encode("ascii")).hexdigest(), encoded
    )
