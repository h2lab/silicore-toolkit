# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Fail-closed, policy-gated RPC dispatch for complete agent action plans."""

import asyncio
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
import sqlite3
from tempfile import mkdtemp
import time
from typing import Any

from websockets.exceptions import ConnectionClosed

from silicore_analysis import import_provider_result
from silicore_dashboard.analysis import (
    AnalysisError,
    AnalysisIndirectProvider,
    AnalysisInteractionProvider,
    AnalysisPathProvider,
    AnalysisProvider,
    save_analysis_result,
)
from silicore_dashboard.analysis.provider import save_cfg_result
from silicore_dashboard.metrics import MetricSpan, MetricsRecorder, MetricValue
from silicore_dashboard import evaluation_report
from silicore_dashboard.firmware import FirmwareWorkspace, decode_dump_candidates
from silicore_dashboard.projects import SavedProject
from silicore_dashboard.rpc import RpcError
from silicore_dashboard.reverse import validate_cfg_results
from silicore_dashboard.workspace import AGENT_DOWNLOAD_MAX_BYTES, download_workspace_file

from .approval import AuditorApprover, create_approval_request
from .composites.core import CompositePlan, expand_composite_plan
from .composites.fault import cached_cpuid, decode_arguments, register_values
from .composites.investigation import bound_sheet
from .composites.peripheral import (
    expand_peripheral_plan,
    prepare_metadata_plan,
    validate_metadata,
    validate_read_response,
)
from .context import RpcRequester, TargetContextError, fetch_target_context
from .contracts import (
    ActionEffect,
    ActionPlan,
    JsonObject,
    JsonValue,
    PlannedAction,
    PolicyDecision,
    PolicyOutcome,
    TargetContext,
    TargetPolicy,
    ToolCall,
    ToolResult,
)
from .disassembly import DisassemblyError, disassemble_thumb
from silicore_dashboard.analysis.indirect import load_indirect_result, save_indirect_result

from .camelot_evidence import camelot_exchange_page
from .firmware_evidence import (
    firmware_evidence_page,
    firmware_indirect_page,
    load_firmware_analysis,
    validate_svd_snapshot,
)
from .knowledge import KnowledgeClient, KnowledgeError
from .memory import MemoryResultError, memory_bytes
from .project.elf import ElfError, ElfInspector
from .skills import SkillBrowser, SkillError
from .tools import PreparedCall, ToolCatalogue
from .sources import SourceBrowser, SourceError
from .store import ContextStore, FirmwareConclusionDraft, StoreError

MAX_RESULT_BYTES = 64 * 1024
_TRUNCATED = '"truncated": true}'
_CONTEXT_BARRIER_EFFECTS = frozenset(
    (ActionEffect.EXECUTION_CONTROL, ActionEffect.WRITE_MEMORY, ActionEffect.UNKNOWN)
)


class GatewayError(RuntimeError):
    """A plan was blocked or interrupted; completed observations remain available."""

    def __init__(
        self,
        message: str,
        results: tuple[ToolResult, ...] = (),
        *,
        decision: PolicyDecision | None = None,
    ) -> None:
        super().__init__(message)
        self.results = results
        self.decision = decision


class GatewayCancelledError(asyncio.CancelledError):
    """Cancellation preserving prior observations and the possibly in-flight call ID."""

    def __init__(self, results: tuple[ToolResult, ...], pending_call_id: str | None) -> None:
        super().__init__("plan cancelled; an in-flight operation may still complete")
        self.results = results
        self.pending_call_id = pending_call_id


def _failure(call_id: str, message: str) -> ToolResult:
    content = json.dumps({"error": message, "outcome": "unknown"}, ensure_ascii=True)
    if len(content) > MAX_RESULT_BYTES:
        content = json.dumps(
            {
                "error": json.dumps(message, ensure_ascii=True)[: MAX_RESULT_BYTES // 4],
                "outcome": "unknown",
                "truncated": True,
            },
            ensure_ascii=True,
        )
    return ToolResult(call_id, content, is_error=True)


def _result(
    call_id: str,
    response: object,
    command_result: bool,
    words: JsonObject | None = None,
    disassembly: JsonObject | None = None,
    register_values_hex: dict[str, str] | None = None,
) -> ToolResult:
    if not isinstance(response, dict):
        return _failure(call_id, "RPC result must be an object; target outcome is unknown")
    if command_result and (
        response.get("class") not in ("done", "running", "connected", "error", "exit")
        or not isinstance(response.get("record"), str)
        or not isinstance(response.get("output"), list)
        or not all(isinstance(line, str) for line in response["output"])
    ):
        return _failure(call_id, "invalid GDB/MI result; target outcome is unknown")
    try:
        serialized = json.dumps(response, ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError):
        return _failure(call_id, "RPC result is not valid JSON; target outcome is unknown")
    envelope: dict[str, object] = {"result": response, "truncated": False}
    if words is not None:
        envelope["words_32"] = words
    if disassembly is not None:
        envelope["disassembly"] = disassembly
    if register_values_hex is not None:
        envelope["register_values_hex"] = register_values_hex
    content = json.dumps(envelope, ensure_ascii=True)
    if len(content) > MAX_RESULT_BYTES:
        content = json.dumps(
            {
                "preview": serialized[: MAX_RESULT_BYTES // 4],
                "original_bytes": len(serialized),
                "truncated": True,
            },
            ensure_ascii=True,
        )
    return ToolResult(call_id, content, is_error=response.get("class") == "error")


def _memory_words(response: object, call: PreparedCall) -> JsonObject | None:
    if not isinstance(response, dict) or response.get("class") != "done":
        return None
    arguments = call.tool_call().arguments
    address, length = arguments["address"], arguments["length"]
    if not isinstance(address, int) or not isinstance(length, int):
        raise ValueError("validated memory read lacks integer address or length")
    try:
        data = memory_bytes(response, address, length)
    except MemoryResultError as error:
        return {"unavailable_reason": str(error)}
    complete = len(data) // 4 * 4
    chunks = [data[index : index + 4] for index in range(0, complete, 4)]
    return {
        "start_address": f"{address:#x}",
        "little_endian": [f"0x{int.from_bytes(chunk, 'little'):08x}" for chunk in chunks],
        "big_endian": [f"0x{int.from_bytes(chunk, 'big'):08x}" for chunk in chunks],
        "trailing_bytes": data[complete:].hex(),
    }


def _filter_svd(response: object, peripheral: str) -> dict[str, object]:
    if not isinstance(response, dict) or not isinstance(response.get("loaded"), bool):
        raise ValueError("malformed SVD metadata response")
    if response["loaded"] is False:
        raise ValueError("no SVD device is loaded")
    peripherals = response.get("peripherals")
    if not isinstance(peripherals, list) or not all(
        isinstance(item, dict) and isinstance(item.get("name"), str) for item in peripherals
    ):
        raise ValueError("malformed SVD peripheral list")
    if peripheral == "*":
        if not all(
            isinstance(item.get("registers"), list)
            and isinstance(item.get("base_address"), int)
            and not isinstance(item["base_address"], bool)
            and item["base_address"] >= 0
            for item in peripherals
        ):
            raise ValueError("malformed SVD peripheral metadata")
        summaries = [
            {
                "name": item["name"],
                "base_address": item["base_address"],
                "register_count": len(item["registers"]),
            }
            for item in peripherals
        ]
        return {**response, "peripherals": summaries}
    selected = [item for item in peripherals if item["name"].casefold() == peripheral.casefold()]
    if not selected:
        raise ValueError(f"SVD peripheral not found: {peripheral}")
    return {**response, "peripherals": selected}


@dataclass(frozen=True)
class _PreparedPlan:
    """Validated, detached plan data; it does not confer authorization."""

    plan_id: str
    context_id: str
    rationale: str
    calls: tuple[PreparedCall, ...]
    purposes: tuple[str, ...]

    def normalized(self) -> ActionPlan:
        """Build a fresh policy/approval view without exposing prepared arguments."""
        return ActionPlan(
            self.plan_id,
            self.context_id,
            self.rationale,
            tuple(
                PlannedAction(call.tool_call(), purpose, call.effects)
                for call, purpose in zip(self.calls, self.purposes)
            ),
        )


@dataclass(frozen=True)
class _FirmwareCandidates:
    context_id: str
    target_epoch: int
    token: str
    target: dict[str, Any]
    regions: dict[int, dict[str, Any]]


@dataclass(frozen=True)
class _ExecutionAssessment:
    """Initial policy decisions for one execution, not an authorization to dispatch."""

    prepared: _PreparedPlan
    policy: TargetPolicy
    expanded_decision: PolicyDecision
    decision: PolicyDecision
    fault_policy_plan: ActionPlan | None
    fault_policy_decision: PolicyDecision | None


def _prepare_plan(plan: ActionPlan, catalogue: ToolCatalogue) -> _PreparedPlan:
    return _PreparedPlan(
        plan.plan_id,
        plan.target_context_id,
        plan.rationale,
        tuple(catalogue.prepare(step.call) for step in plan.steps),
        tuple(step.purpose for step in plan.steps),
    )


@dataclass
class _Trace:
    """Metrics labels and counters of one plan execution."""

    metrics: MetricsRecorder
    session: str | None
    round_index: int | None
    context_fetches: int = 0
    policy_checks: int = 0
    approval_s: float | None = None
    outcome: PolicyOutcome | None = None

    def span(self, stage: str, **attributes: MetricValue) -> AbstractContextManager[MetricSpan]:
        return self.metrics.span(
            stage, session=self.session, round_index=self.round_index, **attributes
        )

    def evaluate(
        self, policy: TargetPolicy, plan: ActionPlan, context: TargetContext, phase: str
    ) -> PolicyDecision:
        self.policy_checks += 1
        with self.span("gateway.policy", phase=phase, steps=len(plan.steps)) as span:
            decision = policy.evaluate(plan, context)
            span.set(outcome=decision.outcome.value)
        if self.outcome is None or phase == "initial" or decision.outcome is PolicyOutcome.DENY:
            self.outcome = decision.outcome
        return decision

    def result(
        self,
        step: int,
        call_id: str,
        response: object,
        *,
        command: bool,
        memory_call: PreparedCall | None = None,
        register_capture: dict[str, int] | None = None,
    ) -> ToolResult:
        with self.span("gateway.result", step=step) as span:
            words = _memory_words(response, memory_call) if memory_call is not None else None
            decoded = None
            if memory_call is not None:
                arguments = memory_call.tool_call().arguments
                if (
                    arguments.get("instruction_set") == "thumb"
                    and isinstance(response, dict)
                    and response.get("class") == "done"
                ):
                    address, length = arguments["address"], arguments["length"]
                    if not isinstance(address, int) or not isinstance(length, int):
                        raise ValueError("validated memory read lacks integer address or length")
                    try:
                        data = memory_bytes(response, address, length)
                        decoded = disassemble_thumb({"bytes": data.hex(), "address": address})
                    except (MemoryResultError, DisassemblyError) as error:
                        result = _failure(call_id, f"code disassembly failed: {error}")
                        span.set(result_bytes=len(result.content), truncated=False, is_error=True)
                        return result
            register_values_hex = (
                {
                    name: f"{'-' if value < 0 else ''}0x{abs(value):08x}"
                    for name, value in register_capture.items()
                }
                if register_capture is not None
                else None
            )
            result = _result(call_id, response, command, words, decoded, register_values_hex)
            span.set(
                result_bytes=len(result.content),
                truncated=result.content.endswith(_TRUNCATED),
                is_error=result.is_error,
            )
        return result

    def summarize(self, span: MetricSpan, results: tuple[ToolResult, ...]) -> None:
        span.set(
            outcome=None if self.outcome is None else self.outcome.value,
            results=len(results),
            errors=sum(result.is_error for result in results),
            result_bytes=sum(len(result.content) for result in results),
            context_fetches=self.context_fetches,
            policy_checks=self.policy_checks,
            approval_s=self.approval_s,
        )


class ToolGateway:
    """Execute validated plans with local policy and optional one-attempt auditor consent.

    No policy and DENY always block dispatch. REQUIRE_APPROVAL needs an explicit
    application-owned callback; providers must never receive this callback.
    """

    def __init__(
        self,
        client: RpcRequester,
        policy: TargetPolicy | None = None,
        *,
        approver: AuditorApprover | None = None,
        approval_timeout: float = 120.0,
        sources: SourceBrowser | None = None,
        sources_current: Callable[[], bool] | None = None,
        project_details: Callable[[str, int, int], JsonObject] | None = None,
        project_details_by_model: Callable[[str, int, int, str], JsonObject] | None = None,
        project_firmware_functions: Callable[[int, int, int], JsonObject] | None = None,
        project_camelot_exchange: Callable[[int, str], JsonObject] | None = None,
        product_tools: Callable[[str, JsonObject], JsonObject] | None = None,
        project_current: Callable[[], bool] | None = None,
        elf: ElfInspector | None = None,
        elf_current: Callable[[], bool] | None = None,
        elf_selected: Callable[[], str | None] | None = None,
        knowledge: KnowledgeClient | None = None,
        skills: SkillBrowser | None = None,
        metrics: MetricsRecorder | None = None,
        firmware_workspace: FirmwareWorkspace | None = None,
        analysis_provider: AnalysisProvider | None = None,
        saved_project: SavedProject | None = None,
        report_provider: str | None = None,
        report_model: str | None = None,
        local_svd: Callable[[], tuple[Path, str] | None] | None = None,
        store: ContextStore | None = None,
    ) -> None:
        """Bind transport, policy and an optional auditor UI with a finite deadline.

        ``metrics`` receives the stages of each plan execution; see
        :meth:`execute`. Records carry identifiers and sizes, never arguments
        or results.
        """
        if (
            isinstance(approval_timeout, bool)
            or not math.isfinite(approval_timeout)
            or approval_timeout <= 0
        ):
            raise ValueError("approval_timeout must be finite and positive")
        self._client = client
        self._policy = policy
        self._approver = approver
        self._approval_timeout = approval_timeout
        self._sources = sources
        self._sources_current = sources_current
        self._project_details = project_details
        self._project_details_by_model = project_details_by_model
        self._project_firmware_functions = project_firmware_functions
        self._project_camelot_exchange = project_camelot_exchange
        self._product_tools = product_tools
        self._project_current = project_current
        self._elf = elf
        self._elf_current = elf_current
        self._elf_selected = elf_selected
        self._knowledge = knowledge
        self._skills = skills
        self._firmware_workspace = firmware_workspace
        self._analysis_provider = analysis_provider
        self._saved_project = saved_project
        self._report_provider = report_provider
        self._report_model = report_model
        self._local_svd = local_svd
        self._store = store
        self._firmware_candidates: _FirmwareCandidates | None = None
        self._catalogue = ToolCatalogue(
            include_knowledge=knowledge is not None,
            include_skills=skills is not None,
            include_firmware=firmware_workspace is not None,
            include_firmware_analysis=firmware_workspace is not None
            and analysis_provider is not None,
        )
        self._lock = asyncio.Lock()
        self._target_epoch = 0
        self._metrics = MetricsRecorder() if metrics is None else metrics

    async def execute(
        self,
        plan: ActionPlan,
        context: TargetContext,
        *,
        session: str | None = None,
        round_index: int | None = None,
    ) -> tuple[ToolResult, ...]:
        """Validate an entire plan, then dispatch sequentially while its context stays live.

        Failures during dispatch yield an error result and stop the chain without
        retry. Context/policy blocks raise GatewayError with earlier results.
        Cancellation propagates and never implies rollback of target operations.
        ``session`` also identifies the journal owner of a recorded interpretation.
        """
        trace = _Trace(self._metrics, session, round_index)
        with trace.span("gateway.execute", steps=len(plan.steps)) as span:
            composite = expand_composite_plan(plan, self._catalogue)
            expanded = plan if composite is None else composite.expanded
            fault_policy_plan: ActionPlan | None = None
            fault_policy_decision: PolicyDecision | None = None
            if self._policy is not None and any(
                step.call.name
                in ("inspect_fault", "investigate_function", "investigate_peripheral")
                for step in plan.steps
            ):
                fault_policy_plan = _prepare_plan(plan, self._catalogue).normalized()
                initial = trace.evaluate(self._policy, fault_policy_plan, context, "composite")
                fault_policy_decision = initial
                if initial.outcome is PolicyOutcome.DENY:
                    raise GatewayError(
                        f"plan blocked ({initial.outcome}): {'; '.join(initial.reasons)}",
                        decision=initial,
                    )
            peripheral = None
            cached: dict[str, ToolResult] = {}
            try:
                peripheral, cached, epoch = await self._prepare_peripherals(
                    expanded, context, trace
                )
                results = await self._execute(
                    expanded if peripheral is None else peripheral.expanded,
                    context,
                    trace,
                    cached=cached,
                    expected_epoch=epoch,
                    prepared_reads=frozenset(
                        child.call_id
                        for group in (() if peripheral is None else peripheral.groups)
                        for child in group.children
                        if child.name == "svd_read_register"
                    ),
                    fault_calls=frozenset(
                        child.call_id
                        for group in (() if composite is None else composite.groups)
                        if any(child.name == "fault_decode" for child in group.children)
                        for child in group.children
                    ),
                    fault_policy_plan=fault_policy_plan,
                    fault_policy_decision=fault_policy_decision,
                )
            except GatewayCancelledError as error:
                if peripheral is not None:
                    error = GatewayCancelledError(
                        peripheral.results(
                            (*cached.values(), *error.results), MAX_RESULT_BYTES, str(error)
                        ),
                        peripheral.parent_id(error.pending_call_id),
                    )
                if composite is not None:
                    translated = GatewayCancelledError(
                        composite.results(error.results, MAX_RESULT_BYTES, str(error)),
                        composite.parent_id(error.pending_call_id),
                    )
                    trace.summarize(span, translated.results)
                    raise translated from error
                trace.summarize(span, error.results)
                raise error
            except GatewayError as error:
                if peripheral is not None:
                    error = GatewayError(
                        str(error),
                        peripheral.results(
                            (*cached.values(), *error.results), MAX_RESULT_BYTES, str(error)
                        ),
                        decision=error.decision,
                    )
                if composite is not None:
                    translated_error = GatewayError(
                        str(error),
                        composite.results(error.results, MAX_RESULT_BYTES, str(error)),
                        decision=error.decision,
                    )
                    trace.summarize(span, translated_error.results)
                    raise translated_error from error
                trace.summarize(span, error.results)
                raise error
            if peripheral is not None:
                results = peripheral.results(results, MAX_RESULT_BYTES)
            if composite is not None:
                results = composite.results(results, MAX_RESULT_BYTES)
            trace.summarize(span, results)
        return results

    async def _prepare_peripherals(
        self, plan: ActionPlan, context: TargetContext, trace: _Trace
    ) -> tuple[CompositePlan | None, dict[str, ToolResult], int | None]:
        if not any(
            step.call.name == "inspect_peripheral"
            or (
                step.call.name == "target_inspect"
                and isinstance(step.call.arguments, dict)
                and step.call.arguments.get("operation") == "peripheral_inspect"
            )
            for step in plan.steps
        ):
            return None, {}, None
        with trace.span("gateway.validate", steps=len(plan.steps)):
            detached = _prepare_plan(plan, self._catalogue).normalized()
            preliminary, selections = prepare_metadata_plan(detached, self._catalogue)
            prepared = _prepare_plan(preliminary, self._catalogue)
        if prepared.context_id != context.context_id:
            raise GatewayError("plan does not match the supplied target context")
        if self._policy is None:
            raise GatewayError("no target policy configured; execution is disabled")
        policy = self._policy
        epoch = self._target_epoch
        metadata: dict[str, object] = {}
        cached: dict[str, ToolResult] = {}
        originals = {step.call.call_id: step.call for step in detached.steps}
        pending: str | None = None
        async with self._lock:
            if epoch != self._target_epoch:
                raise GatewayError("target may have changed while preparing SVD metadata")
            decision = trace.evaluate(policy, prepared.normalized(), context, "preparation")
            if decision.outcome not in (PolicyOutcome.ALLOW, PolicyOutcome.REQUIRE_APPROVAL) or (
                decision.outcome is PolicyOutcome.REQUIRE_APPROVAL and self._approver is None
            ):
                raise GatewayError(
                    f"plan blocked ({decision.outcome}): {'; '.join(decision.reasons)}",
                    decision=decision,
                )
            try:
                for step, (parent, child) in enumerate(selections.items()):
                    single = ActionPlan(
                        plan.plan_id,
                        plan.target_context_id,
                        plan.rationale,
                        (PlannedAction(child, "Prepare SVD metadata before final approval"),),
                    )
                    single = _prepare_plan(single, self._catalogue).normalized()
                    metadata_decision = trace.evaluate(policy, single, context, "metadata")
                    if metadata_decision.outcome not in (
                        PolicyOutcome.ALLOW,
                        PolicyOutcome.REQUIRE_APPROVAL,
                    ):
                        raise GatewayError(
                            "SVD metadata preparation is prohibited", decision=metadata_decision
                        )
                    if metadata_decision.outcome is PolicyOutcome.REQUIRE_APPROVAL:
                        started = time.perf_counter()
                        try:
                            with trace.span("gateway.approval", steps=1):
                                await self._approve(single, context, metadata_decision)
                        finally:
                            trace.approval_s = (trace.approval_s or 0) + (
                                time.perf_counter() - started
                            )
                    trace.context_fetches += 1
                    try:
                        with trace.span("gateway.context", step=step) as span:
                            live = await fetch_target_context(self._client)
                            span.set(changed=live != context)
                    except (RpcError, OSError, ConnectionClosed, TargetContextError) as error:
                        raise GatewayError(f"cannot verify live target context: {error}") from error
                    if live != context:
                        raise GatewayError("target context changed; replan before SVD preparation")
                    if (
                        trace.evaluate(
                            policy, prepared.normalized(), context, "preparation-recheck"
                        )
                        != decision
                        or trace.evaluate(policy, single, context, "metadata-recheck")
                        != metadata_decision
                    ):
                        raise GatewayError("target policy changed; a fresh assessment is required")
                    call = self._catalogue.prepare(child)
                    pending = parent
                    try:
                        with trace.span(
                            "gateway.call",
                            kind="svd-preparation",
                            step=step,
                            tool=call.name,
                            method=call.method,
                        ):
                            response = await self._client.request(
                                call.method, json.loads(call.params_json), timeout=call.timeout + 5
                            )
                    except (RpcError, OSError, ConnectionClosed) as error:
                        raise GatewayError(
                            f"SVD preparation failed: {error}", (_failure(parent, str(error)),)
                        ) from error
                    pending = None
                    metadata[parent] = response
                    cached[child.call_id] = trace.result(0, child.call_id, response, command=False)
                    try:
                        validate_metadata(response, originals[parent].arguments)
                    except ValueError as error:
                        result = cached[child.call_id]
                        cached[child.call_id] = ToolResult(
                            result.call_id, result.content, is_error=True
                        )
                        raise GatewayError(f"SVD preparation failed: {error}") from error
                try:
                    peripheral = expand_peripheral_plan(
                        detached, preliminary, selections, metadata, self._catalogue
                    )
                except ValueError as error:
                    raise GatewayError(f"SVD preparation failed: {error}") from error
            except asyncio.CancelledError as error:
                partial = self._partial_svd_preparation(selections, cached, "preparation cancelled")
                raise GatewayCancelledError(partial, pending) from error
            except GatewayError as error:
                partial = self._partial_svd_preparation(selections, cached, str(error))
                completed = {result.call_id for result in partial}
                raise GatewayError(
                    str(error),
                    partial
                    + tuple(result for result in error.results if result.call_id not in completed),
                    decision=error.decision,
                ) from error
        return peripheral, cached, epoch

    @staticmethod
    def _partial_svd_preparation(
        selections: dict[str, ToolCall], cached: dict[str, ToolResult], reason: str
    ) -> tuple[ToolResult, ...]:
        partial: list[ToolResult] = []
        for parent, child in selections.items():
            result = cached.get(child.call_id)
            if result is None:
                continue
            content = json.dumps(
                {
                    "result": {
                        "complete": False,
                        "interruption": reason[:1024],
                        "operations": [
                            {
                                "call_id": child.call_id,
                                "tool": child.name,
                                "is_error": result.is_error,
                                "observation": json.loads(result.content),
                            }
                        ],
                    },
                    "truncated": False,
                },
                ensure_ascii=True,
            )
            partial.append(ToolResult(parent, content, is_error=True))
        return tuple(partial)

    def _prepare_execution(
        self,
        plan: ActionPlan,
        context: TargetContext,
        trace: _Trace,
        *,
        prepared_reads: frozenset[str],
        fault_calls: frozenset[str],
    ) -> _PreparedPlan:
        with trace.span("gateway.validate", steps=len(plan.steps)):
            prepared = _prepare_plan(plan, self._catalogue)
        for call in prepared.calls:
            if call.name == "fault_decode" and call.tool_call().arguments["use_cached_cpuid"]:
                try:
                    cached_cpuid(context)
                except ValueError as error:
                    raise GatewayError(str(error)) from error
        if any(
            call.name == "svd_read_register" and call.call_id not in prepared_reads
            for call in prepared.calls
        ):
            raise GatewayError("SVD register reads require a prepared peripheral inspection")
        if any(
            call.name in ("diagnostic_registers", "fault_decode")
            and call.call_id not in fault_calls
            for call in prepared.calls
        ):
            raise GatewayError("diagnostic operations require a prepared fault inspection")
        if prepared.context_id != context.context_id:
            raise GatewayError("plan does not match the supplied target context")
        return prepared

    def _assess_execution(
        self,
        prepared: _PreparedPlan,
        policy: TargetPolicy,
        context: TargetContext,
        trace: _Trace,
        fault_policy_plan: ActionPlan | None,
        fault_policy_decision: PolicyDecision | None,
    ) -> _ExecutionAssessment:
        expanded_decision = trace.evaluate(policy, prepared.normalized(), context, "initial")
        decision = expanded_decision
        if (
            fault_policy_decision is not None
            and fault_policy_decision.outcome is PolicyOutcome.REQUIRE_APPROVAL
            and decision.outcome is PolicyOutcome.ALLOW
        ):
            decision = PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (*decision.reasons, *fault_policy_decision.reasons),
            )
        if decision.outcome not in (PolicyOutcome.ALLOW, PolicyOutcome.REQUIRE_APPROVAL) or (
            decision.outcome is PolicyOutcome.REQUIRE_APPROVAL and self._approver is None
        ):
            raise GatewayError(
                f"plan blocked ({decision.outcome}): {'; '.join(decision.reasons)}",
                decision=decision,
            )
        return _ExecutionAssessment(
            prepared, policy, expanded_decision, decision, fault_policy_plan, fault_policy_decision
        )

    async def _approve_execution(
        self, assessment: _ExecutionAssessment, context: TargetContext, trace: _Trace
    ) -> None:
        if assessment.decision.outcome is not PolicyOutcome.REQUIRE_APPROVAL:
            return
        started = time.perf_counter()
        try:
            with trace.span("gateway.approval", steps=len(assessment.prepared.calls)):
                await self._approve(assessment.prepared.normalized(), context, assessment.decision)
        finally:
            trace.approval_s = (trace.approval_s or 0) + (time.perf_counter() - started)

    async def _check_dispatch(
        self,
        assessment: _ExecutionAssessment,
        context: TargetContext,
        trace: _Trace,
        step: int,
        results: list[ToolResult],
    ) -> None:
        trace.context_fetches += 1
        try:
            with trace.span("gateway.context", step=step) as span:
                live = await fetch_target_context(self._client)
                span.set(changed=live != context)
        except (RpcError, OSError, ConnectionClosed, TargetContextError) as error:
            raise GatewayError(
                f"cannot verify live target context: {error}", tuple(results)
            ) from error
        if live != context:
            raise GatewayError("target context changed; replan before dispatch", tuple(results))
        calls = assessment.prepared.calls
        if step and not _CONTEXT_BARRIER_EFFECTS.isdisjoint(calls[step - 1].effects):
            raise GatewayError(
                "previous operation may have changed the target; "
                "a fresh plan and assessment are required",
                tuple(results),
            )
        current = trace.evaluate(
            assessment.policy, assessment.prepared.normalized(), context, "recheck"
        )
        if current != assessment.expanded_decision:
            raise GatewayError(
                "target policy changed; a fresh assessment is required",
                tuple(results),
                decision=current,
            )
        if assessment.fault_policy_plan is not None:
            composite_decision = trace.evaluate(
                assessment.policy, assessment.fault_policy_plan, context, "composite-recheck"
            )
            if composite_decision != assessment.fault_policy_decision:
                raise GatewayError(
                    "target policy changed; a fresh assessment is required",
                    tuple(results),
                    decision=composite_decision,
                )

    async def _execute(
        self,
        plan: ActionPlan,
        context: TargetContext,
        trace: _Trace,
        *,
        cached: dict[str, ToolResult] | None = None,
        expected_epoch: int | None = None,
        prepared_reads: frozenset[str] = frozenset(),
        fault_calls: frozenset[str] = frozenset(),
        fault_policy_plan: ActionPlan | None = None,
        fault_policy_decision: PolicyDecision | None = None,
    ) -> tuple[ToolResult, ...]:
        prepared = self._prepare_execution(
            plan, context, trace, prepared_reads=prepared_reads, fault_calls=fault_calls
        )
        policy = self._policy
        if policy is None:
            raise GatewayError("no target policy configured; execution is disabled")
        calls = prepared.calls
        results: list[ToolResult] = []
        target_epoch = self._target_epoch if expected_epoch is None else expected_epoch
        async with self._lock:
            if target_epoch != self._target_epoch:
                raise GatewayError(
                    "target may have changed while the plan was waiting; "
                    "a fresh plan and assessment are required"
                )
            assessment = self._assess_execution(
                prepared, policy, context, trace, fault_policy_plan, fault_policy_decision
            )
            pending_call_id = None
            changed_target = False
            try:
                await self._approve_execution(assessment, context, trace)
                for step, call in enumerate(calls):
                    await self._check_dispatch(assessment, context, trace, step, results)
                    if cached is not None and call.call_id in cached:
                        results.append(cached[call.call_id])
                        continue
                    if not _CONTEXT_BARRIER_EFFECTS.isdisjoint(call.effects):
                        self._target_epoch += 1
                        changed_target = True
                    labels: dict[str, MetricValue] = {
                        "step": step,
                        "tool": call.name,
                        "method": call.method,
                    }
                    if call.name in (
                        "firmware_list",
                        "firmware_dynamic",
                        "firmware_record_conclusion",
                        "firmware_hardware_evidence",
                        "firmware_dump_candidates",
                        "firmware_dump_region",
                        "firmware_analyze",
                        "firmware_cfg",
                        "firmware_paths",
                        "firmware_check_path",
                        "firmware_reachability",
                        "firmware_resolve_indirect",
                        "firmware_functions",
                        "firmware_decompile",
                    ):
                        pending_call_id = call.call_id
                        try:
                            with trace.span("gateway.call", kind="firmware", **labels):
                                firmware_result = await self._firmware_operation(
                                    call, context, target_epoch, trace.session
                                )
                        except TimeoutError:
                            detail = (
                                "; the native analysis may still be running and modifying its project"
                                if call.name == "firmware_analyze"
                                else (
                                    "; the data-flow scan may still be running"
                                    if call.name == "firmware_resolve_indirect"
                                    else ""
                                )
                            )
                            results.append(
                                _failure(call.call_id, f"firmware operation timed out{detail}")
                            )
                            break
                        except (
                            AnalysisError,
                            RpcError,
                            OSError,
                            ConnectionClosed,
                            ValueError,
                            StoreError,
                            sqlite3.Error,
                        ) as error:
                            results.append(
                                _failure(call.call_id, f"firmware operation failed: {error}")
                            )
                            break
                        pending_call_id = None
                        result = trace.result(step, call.call_id, firmware_result, command=False)
                        results.append(result)
                        if result.is_error:
                            break
                        continue
                    if call.method.startswith("local.investigation."):
                        arguments = call.tool_call().arguments
                        try:
                            with trace.span("gateway.call", kind="investigation", **labels):
                                if call.name == "investigation_unavailable":
                                    evidence = {
                                        "section": arguments["section"],
                                        "unavailable_reason": arguments["reason"],
                                    }
                                else:
                                    evidence = await self._investigation_firmware(
                                        arguments, call.timeout
                                    )
                        except (ElfError, SourceError, ValueError) as error:
                            results.append(_failure(call.call_id, str(error)))
                            break
                        result = trace.result(step, call.call_id, evidence, command=False)
                        results.append(result)
                        if result.is_error:
                            break
                        continue
                    if call.method.startswith("local.report."):
                        if (
                            self._saved_project is None
                            or self._project_current is None
                            or not self._project_current()
                        ):
                            raise GatewayError(
                                "report requires the selected named project",
                                tuple(results),
                            )
                        try:
                            with trace.span("gateway.call", kind="report", **labels):
                                arguments = call.tool_call().arguments
                                if call.name == "report_context":
                                    version = arguments["version"]
                                    section = arguments["section"]
                                    offset = arguments["offset"]
                                    limit = arguments["limit"]
                                    if (
                                        not isinstance(version, str)
                                        or not isinstance(section, str)
                                        or type(offset) is not int
                                        or type(limit) is not int
                                    ):
                                        raise ValueError("invalid report context arguments")
                                    report_data = await asyncio.to_thread(
                                        evaluation_report.context,
                                        self._saved_project,
                                        version,
                                        section,
                                        offset,
                                        limit,
                                    )
                                elif (
                                    self._store is None
                                    or self._store.active_audit is None
                                    or self._product_tools is None
                                ):
                                    raise ValueError(
                                        "report generation requires an active audit and product sharing"
                                    )
                                elif call.name == "report_prepare":
                                    self._product_tools("audit_requirements", {})
                                    report_data = await asyncio.to_thread(
                                        evaluation_report.prepare,
                                        self._saved_project,
                                        self._store.active_audit,
                                        self._store.audit_writer,
                                    )
                                elif call.name == "report_snapshot":
                                    self._product_tools("audit_requirements", {})
                                    snapshot_id = arguments["snapshot_id"]
                                    section = arguments["section"]
                                    offset = arguments["offset"]
                                    limit = arguments["limit"]
                                    if (
                                        not isinstance(snapshot_id, str)
                                        or not isinstance(section, str)
                                        or type(offset) is not int
                                        or type(limit) is not int
                                    ):
                                        raise ValueError("invalid report snapshot arguments")
                                    report_data = await asyncio.to_thread(
                                        evaluation_report.snapshot_details,
                                        self._saved_project,
                                        snapshot_id,
                                        self._store.active_audit,
                                        section,
                                        offset,
                                        limit,
                                    )
                                else:
                                    self._product_tools("audit_requirements", {})
                                    snapshot_id = arguments["snapshot_id"]
                                    version = arguments["version"]
                                    model_version = arguments["model_version"]
                                    model_reference = arguments.get("model_reference")
                                    narrative = arguments.get("narrative", "")
                                    product_narrative = arguments.get("product_narrative", "")
                                    threat_narrative = arguments.get("threat_narrative", "")
                                    equipment = arguments.get("equipment", "")
                                    sources = arguments.get("sources", [])
                                    if (
                                        not isinstance(snapshot_id, str)
                                        or not isinstance(version, str)
                                        or not isinstance(model_version, str)
                                        or (
                                            model_reference is not None
                                            and not isinstance(model_reference, str)
                                        )
                                        or not isinstance(narrative, str)
                                        or not isinstance(product_narrative, str)
                                        or not isinstance(threat_narrative, str)
                                        or not isinstance(equipment, str)
                                        or not isinstance(sources, list)
                                        or not all(isinstance(source, str) for source in sources)
                                    ):
                                        raise ValueError("invalid report arguments")
                                    if not self._report_provider:
                                        raise ValueError("LLM provider identity is unavailable")
                                    if (
                                        self._report_model
                                        and model_reference
                                        and self._report_model != model_reference
                                    ):
                                        raise ValueError(
                                            "declared model does not match the provider configuration"
                                        )
                                    selected_model = self._report_model or model_reference
                                    if not selected_model:
                                        raise ValueError(
                                            "model reference must be supplied by the auditor"
                                        )
                                    llm: JsonObject = {
                                        "provider": self._report_provider,
                                        "model": selected_model,
                                        "version": model_version,
                                        "model_source": (
                                            "Provider configuration"
                                            if self._report_model
                                            else "Auditor declaration"
                                        ),
                                        "version_source": "Auditor declaration",
                                    }
                                    report_data = await asyncio.to_thread(
                                        evaluation_report.generate,
                                        self._saved_project,
                                        snapshot_id,
                                        version,
                                        self._store.active_audit,
                                        self._store.audit_writer,
                                        llm,
                                        narrative,
                                        tuple(
                                            source for source in sources if isinstance(source, str)
                                        ),
                                        product_narrative,
                                        threat_narrative,
                                        equipment,
                                    )
                        except (OSError, sqlite3.Error, ValueError) as error:
                            results.append(
                                _failure(call.call_id, f"report operation failed: {error}")
                            )
                            break
                        results.append(trace.result(step, call.call_id, report_data, command=False))
                        continue
                    if call.method.startswith("local.audit."):
                        if self._product_tools is None:
                            raise GatewayError("product sharing is disabled", tuple(results))
                        try:
                            with trace.span("gateway.call", kind="audit", **labels):
                                product_data = self._product_tools(
                                    call.name, call.tool_call().arguments
                                )
                        except ValueError as error:
                            results.append(
                                ToolResult(
                                    call.call_id, json.dumps({"error": str(error)}), is_error=True
                                )
                            )
                            break
                        results.append(
                            trace.result(step, call.call_id, product_data, command=False)
                        )
                        continue
                    if call.method == "local.project.camelot_exchange":
                        if (
                            self._project_camelot_exchange is None
                            or self._project_current is None
                            or not self._project_current()
                        ):
                            raise GatewayError(
                                "loaded project changed or Camelot evidence is unavailable; "
                                "open a new agent session",
                                tuple(results),
                            )
                        arguments = call.tool_call().arguments
                        link_id, task = arguments["link_id"], arguments["task"]
                        if type(link_id) is not int or not isinstance(task, str):
                            raise GatewayError("invalid Camelot evidence arguments", tuple(results))
                        try:
                            with trace.span("gateway.call", kind="project", **labels):
                                comparison = await asyncio.wait_for(
                                    asyncio.to_thread(
                                        self._project_camelot_exchange, link_id, task
                                    ),
                                    timeout=call.timeout,
                                )
                        except TimeoutError:
                            results.append(
                                _failure(call.call_id, "Camelot evidence access timed out")
                            )
                            break
                        except (AnalysisError, OSError, sqlite3.Error, ValueError) as error:
                            results.append(_failure(call.call_id, str(error)))
                            break
                        if not self._project_current():
                            raise GatewayError(
                                "loaded project changed during Camelot evidence access; "
                                "open a new agent session",
                                tuple(results),
                            )
                        results.append(trace.result(step, call.call_id, comparison, command=False))
                        continue
                    if call.method == "local.project.firmware_functions":
                        if (
                            self._project_firmware_functions is None
                            or self._project_current is None
                            or not self._project_current()
                        ):
                            raise GatewayError(
                                "loaded project changed or firmware association is unavailable; "
                                "open a new agent session",
                                tuple(results),
                            )
                        arguments = call.tool_call().arguments
                        link_id, offset, limit = (
                            arguments["link_id"],
                            arguments["offset"],
                            arguments["limit"],
                        )
                        if any(type(value) is not int for value in (link_id, offset, limit)):
                            raise GatewayError("invalid project firmware arguments", tuple(results))
                        assert isinstance(link_id, int)
                        assert isinstance(offset, int) and isinstance(limit, int)
                        try:
                            with trace.span("gateway.call", kind="project", **labels):
                                page = await asyncio.wait_for(
                                    asyncio.to_thread(
                                        self._project_firmware_functions, link_id, offset, limit
                                    ),
                                    timeout=call.timeout,
                                )
                        except TimeoutError:
                            results.append(
                                _failure(call.call_id, "project firmware access timed out")
                            )
                            break
                        except (AnalysisError, OSError, sqlite3.Error, ValueError) as error:
                            results.append(_failure(call.call_id, str(error)))
                            break
                        if not self._project_current():
                            raise GatewayError(
                                "loaded project changed during firmware access; "
                                "open a new agent session",
                                tuple(results),
                            )
                        results.append(trace.result(step, call.call_id, page, command=False))
                        continue
                    if call.method == "local.project.details":
                        if (
                            self._project_details is None
                            or self._project_current is None
                            or not self._project_current()
                        ):
                            raise GatewayError(
                                "loaded project changed or project metadata is unavailable; "
                                "open a new agent session",
                                tuple(results),
                            )
                        arguments = call.tool_call().arguments
                        section, offset, limit = (
                            arguments["section"],
                            arguments["offset"],
                            arguments["limit"],
                        )
                        model_id = arguments.get("model_id")
                        if (
                            not isinstance(section, str)
                            or not isinstance(offset, int)
                            or isinstance(offset, bool)
                            or not isinstance(limit, int)
                            or isinstance(limit, bool)
                            or (model_id is not None and not isinstance(model_id, str))
                        ):
                            raise GatewayError("invalid project metadata arguments", tuple(results))
                        try:
                            with trace.span("gateway.call", kind="project", **labels):
                                if model_id is None:
                                    details = await asyncio.to_thread(
                                        self._project_details, section, offset, limit
                                    )
                                else:
                                    if self._project_details_by_model is None:
                                        raise GatewayError(
                                            "individual threat-model metadata is unavailable",
                                            tuple(results),
                                        )
                                    assert isinstance(model_id, str)
                                    details = await asyncio.to_thread(
                                        self._project_details_by_model,
                                        section,
                                        offset,
                                        limit,
                                        model_id,
                                    )
                        except ValueError as error:
                            results.append(
                                ToolResult(
                                    call.call_id,
                                    json.dumps({"error": str(error)}, ensure_ascii=True),
                                    is_error=True,
                                )
                            )
                            break
                        if not self._project_current():
                            raise GatewayError(
                                "loaded project changed during metadata access; "
                                "open a new agent session",
                                tuple(results),
                            )
                        results.append(trace.result(step, call.call_id, details, command=False))
                        continue
                    if call.method.startswith("local.skill."):
                        if self._skills is None:
                            raise GatewayError("skill access is unavailable", tuple(results))
                        try:
                            with trace.span("gateway.call", kind="skill", **labels):
                                skill_result = await asyncio.wait_for(
                                    asyncio.to_thread(
                                        self._skills.execute,
                                        call.name,
                                        json.loads(call.params_json),
                                    ),
                                    timeout=call.timeout,
                                )
                        except TimeoutError:
                            results.append(
                                ToolResult(
                                    call.call_id,
                                    json.dumps({"error": "skill access timed out"}),
                                    is_error=True,
                                )
                            )
                            break
                        except SkillError as error:
                            results.append(
                                ToolResult(
                                    call.call_id,
                                    json.dumps({"error": str(error)}, ensure_ascii=True),
                                    is_error=True,
                                )
                            )
                            break
                        result = trace.result(step, call.call_id, skill_result, command=False)
                        results.append(result)
                        if result.is_error:
                            break
                        continue
                    if call.method.startswith("knowledge."):
                        if self._knowledge is None:
                            raise GatewayError(
                                "knowledge access is unavailable; open a configured agent session",
                                tuple(results),
                            )
                        try:
                            with trace.span("gateway.call", kind="knowledge", **labels):
                                knowledge_result = await self._knowledge.execute(
                                    call.name, json.loads(call.params_json), call.timeout
                                )
                        except KnowledgeError as error:
                            results.append(
                                ToolResult(
                                    call.call_id,
                                    json.dumps({"error": str(error)}, ensure_ascii=True),
                                    is_error=True,
                                )
                            )
                            break
                        results.append(
                            trace.result(step, call.call_id, knowledge_result, command=False)
                        )
                        continue
                    if call.method.startswith("local.source."):
                        if (
                            self._sources is None
                            or self._sources_current is None
                            or not self._sources_current()
                        ):
                            raise GatewayError(
                                "loaded project changed or source access is unavailable; "
                                "open a new agent session",
                                tuple(results),
                            )
                        try:
                            with trace.span("gateway.call", kind="source", **labels):
                                source_result = await asyncio.wait_for(
                                    asyncio.to_thread(
                                        self._sources.execute,
                                        call.name,
                                        json.loads(call.params_json),
                                    ),
                                    timeout=call.timeout,
                                )
                        except TimeoutError:
                            results.append(
                                ToolResult(
                                    call.call_id,
                                    json.dumps(
                                        {
                                            "error": "source access timed out; "
                                            "the local read may still finish"
                                        }
                                    ),
                                    is_error=True,
                                )
                            )
                            break
                        except SourceError as error:
                            results.append(
                                ToolResult(
                                    call.call_id,
                                    json.dumps({"error": str(error)}, ensure_ascii=True),
                                    is_error=True,
                                )
                            )
                            break
                        if not self._sources_current():
                            raise GatewayError(
                                "loaded project changed during source access; "
                                "open a new agent session",
                                tuple(results),
                            )
                        result = trace.result(step, call.call_id, source_result, command=False)
                        results.append(result)
                        if result.is_error:
                            break
                        continue
                    if call.method.startswith("local.elf."):
                        if (
                            self._elf is None
                            or self._elf_current is None
                            or not self._elf_current()
                        ):
                            raise GatewayError(
                                "loaded project changed or ELF analysis is unavailable; "
                                "open a new agent session",
                                tuple(results),
                            )
                        try:
                            with trace.span("gateway.call", kind="elf", **labels):
                                if self._elf_selected is not None:
                                    selected = self._elf_selected()
                                    if selected is not None:
                                        self._elf.select(selected)
                                elf_result = await asyncio.wait_for(
                                    asyncio.to_thread(
                                        self._elf.execute,
                                        call.name,
                                        json.loads(call.params_json),
                                    ),
                                    timeout=call.timeout,
                                )
                                if (
                                    call.name == "investigate_function"
                                    and call.tool_call().arguments["include_source"]
                                ):
                                    elf_result["source"] = await self._investigation_sources(
                                        str(call.tool_call().arguments["function"]), call.timeout
                                    )
                                if call.name == "investigate_function":
                                    elf_result = bound_sheet(elf_result)
                        except TimeoutError:
                            results.append(
                                ToolResult(
                                    call.call_id,
                                    json.dumps(
                                        {
                                            "error": "ELF analysis timed out; "
                                            "the local analysis may still finish"
                                        }
                                    ),
                                    is_error=True,
                                )
                            )
                            break
                        except (ElfError, SourceError, ValueError) as error:
                            results.append(
                                ToolResult(
                                    call.call_id,
                                    json.dumps({"error": str(error)}, ensure_ascii=True),
                                    is_error=True,
                                )
                            )
                            break
                        if not self._elf_current():
                            raise GatewayError(
                                "loaded project changed during ELF analysis; "
                                "open a new agent session",
                                tuple(results),
                            )
                        result = trace.result(step, call.call_id, elf_result, command=False)
                        results.append(result)
                        if result.is_error:
                            break
                        continue
                    pending_call_id = call.call_id
                    if call.name == "workspace_download":
                        with trace.span("gateway.call", kind="download", **labels) as span:
                            result = await self._download(call)
                            span.set(result_bytes=len(result.content), is_error=result.is_error)
                        results.append(result)
                        pending_call_id = None
                        if result.is_error:
                            break
                        continue
                    method = call.method
                    params = json.loads(call.params_json)
                    if call.name == "fault_decode":
                        try:
                            params = decode_arguments(call, calls, results, context)
                        except ValueError as error:
                            results.append(
                                _failure(call.call_id, f"invalid fault capture: {error}")
                            )
                            pending_call_id = None
                            break
                        method = "diagnostics.decode_fault"
                        labels["method"] = method
                    try:
                        with trace.span("gateway.call", kind="rpc", **labels):
                            response = await self._client.request(
                                method, params, timeout=call.timeout + 5
                            )
                    except (RpcError, OSError, ConnectionClosed) as error:
                        results.append(
                            _failure(
                                call.call_id, f"RPC failed; target outcome is unknown: {error}"
                            )
                        )
                        break
                    register_capture: dict[str, int] | None = None
                    try:
                        if call.name == "diagnostic_registers":
                            register_capture = register_values(
                                response, call.tool_call().arguments["names"]
                            )
                        elif call.name == "memory_read" and call.call_id in fault_calls:
                            memory_args = call.tool_call().arguments
                            address, length = memory_args["address"], memory_args["length"]
                            if not isinstance(address, int) or not isinstance(length, int):
                                raise ValueError("invalid fault capture memory bounds")
                            memory_bytes(response, address, length)
                        elif call.name == "fault_decode":
                            if not isinstance(response, dict) or "error" in response:
                                raise ValueError(f"fault decoder failed: {response}")
                            if call.tool_call().arguments["use_cached_cpuid"] and response.get(
                                "reused_identification"
                            ) != {
                                "name": "CPUID",
                                "value": f"0x{cached_cpuid(context):08X}",
                                "source": "architecture-probe",
                            }:
                                raise ValueError("fault decoder did not confirm cached CPUID reuse")
                            if (
                                not isinstance(response.get("available"), bool)
                                or not isinstance(response.get("missing_memory"), list)
                                or not isinstance(response.get("missing_registers"), list)
                                or response.get("input_byte_order") != "little"
                            ):
                                raise ValueError("malformed fault decoder response")
                    except (ValueError, MemoryResultError) as error:
                        results.append(_failure(call.call_id, f"fault inspection failed: {error}"))
                        pending_call_id = None
                        break
                    peripheral = call.tool_call().arguments.get("peripheral")
                    if call.name == "svd_peripherals" and isinstance(peripheral, str):
                        try:
                            response = _filter_svd(response, peripheral)
                        except ValueError as error:
                            results.append(
                                ToolResult(
                                    call.call_id,
                                    json.dumps({"error": str(error)}, ensure_ascii=True),
                                    is_error=True,
                                )
                            )
                            break
                    if call.name == "svd_read_register":
                        fingerprint = call.tool_call().arguments["fingerprint"]
                        metadata = None
                        for item in (cached or {}).values():
                            document = json.loads(item.content)
                            candidate = document.get("result")
                            if (
                                isinstance(candidate, dict)
                                and candidate.get("fingerprint") == fingerprint
                            ):
                                metadata = candidate
                                break
                        try:
                            response = validate_read_response(
                                response, call.tool_call(), metadata, context.gdb_byte_order
                            )
                        except ValueError as error:
                            results.append(
                                _failure(call.call_id, f"SVD register read failed: {error}")
                            )
                            pending_call_id = None
                            break
                    result = trace.result(
                        step,
                        call.call_id,
                        response,
                        command=call.method in ("command.execute", "mi.execute"),
                        memory_call=call if call.name == "memory_read" else None,
                        register_capture=register_capture,
                    )
                    results.append(result)
                    pending_call_id = None
                    if result.is_error:
                        break
            except asyncio.CancelledError as error:
                raise GatewayCancelledError(tuple(results), pending_call_id) from error
            finally:
                if changed_target:
                    self._target_epoch += 1
        return tuple(results)

    async def _investigation_sources(self, pattern: str, timeout: float) -> JsonObject:
        """Gather source evidence only through the consent-bound source browser."""
        if self._sources is None:
            return {"unavailable_reason": "authorized source access is unavailable"}
        if self._sources_current is None or not self._sources_current():
            raise SourceError("loaded source project changed; open a new agent session")

        def read() -> JsonObject:
            assert self._sources is not None
            search = self._sources.investigation_search(pattern)
            matches = search.get("matches")
            snippets: list[JsonValue] = []
            paths: set[str] = set()
            if isinstance(matches, list):
                for match in matches:
                    if not isinstance(match, dict):
                        continue
                    path, line = match.get("path"), match.get("line")
                    if not isinstance(path, str) or not isinstance(line, int) or path in paths:
                        continue
                    if len(paths) >= 4:
                        break
                    paths.add(path)
                    snippets.append(
                        self._sources.execute(
                            "read", {"path": path, "offset": max(1, line - 10), "limit": 100}
                        )
                    )
            return {
                "search": search,
                "snippets": snippets,
                "note": "Literal source references and bounded excerpts; not proof of "
                "a function definition, complete body or compiled firmware identity.",
            }

        try:
            result = await asyncio.wait_for(asyncio.to_thread(read), timeout=timeout)
        except TimeoutError:
            return {"unavailable_reason": "authorized source investigation timed out"}
        except SourceError as error:
            return {"unavailable_reason": str(error)}
        if not self._sources_current():
            raise SourceError("loaded source project changed during investigation")
        return result

    async def _investigation_firmware(self, arguments: JsonObject, timeout: float) -> JsonObject:
        """Collect firmware references without inferring compiled configuration from names."""
        name = arguments["peripheral"]
        if not isinstance(name, str):
            raise ValueError("peripheral must be a string")
        evidence: JsonObject = {"source": await self._investigation_sources(name, timeout)}
        if self._elf is None:
            evidence["elf_symbols"] = {
                "unavailable_reason": "transferred ELF access is unavailable"
            }
        else:
            if self._elf_current is None or not self._elf_current():
                raise ElfError("loaded ELF project changed; open a new agent session")
            params: JsonObject = {"symbol": name, "offset": 0, "limit": 16}
            if "file" in arguments:
                params["file"] = arguments["file"]
            try:
                evidence["elf_symbols"] = await asyncio.wait_for(
                    asyncio.to_thread(self._elf.execute, "elf_symbol_lookup", params),
                    timeout=timeout,
                )
            except TimeoutError:
                evidence["elf_symbols"] = {"unavailable_reason": "ELF symbol search timed out"}
            except ElfError as error:
                evidence["elf_symbols"] = {"unavailable_reason": str(error)}
            if not self._elf_current():
                raise ElfError("loaded ELF project changed during firmware investigation")
        evidence["note"] = (
            "Literal references and symbol matches, not proof of compiled usage, "
            "runtime reachability or register configuration."
        )
        return bound_sheet(evidence)

    async def _firmware_operation(
        self, call: PreparedCall, context: TargetContext, target_epoch: int, session: str | None
    ) -> JsonObject:
        workspace = self._firmware_workspace
        if workspace is None:
            raise ValueError("firmware workspace is unavailable")
        if call.name == "firmware_record_conclusion":
            return await asyncio.wait_for(
                self._record_firmware_conclusion(call, workspace, context, session),
                timeout=call.timeout,
            )
        if call.name == "firmware_hardware_evidence":
            return await asyncio.wait_for(
                self._firmware_hardware_evidence(call, workspace, context), timeout=call.timeout
            )
        if call.name == "firmware_list":
            images = await asyncio.wait_for(
                asyncio.to_thread(workspace.list_images), timeout=call.timeout
            )
            offset = call.tool_call().arguments["offset"]
            if not isinstance(offset, int) or isinstance(offset, bool):
                raise ValueError("firmware list offset must be an integer")
            next_offset = offset + 100
            return {
                "images": [
                    {
                        "image_id": image.image_id,
                        "regions": [
                            {"start": region["start"], "end": region["end"]}
                            for region in image.manifest["regions"]
                        ],
                    }
                    for image in images[offset:next_offset]
                ],
                "next_offset": next_offset if next_offset < len(images) else None,
            }
        if call.name == "firmware_dynamic":
            from silicore_dashboard.analysis.dynamic_request import run_dynamic, summarize_dynamic

            if self._project_current is not None and not self._project_current():
                raise AnalysisError("project changed; open a new agent session")
            arguments = call.tool_call().arguments
            image_id = arguments["image_id"]
            if not isinstance(image_id, str):
                raise AnalysisError("invalid firmware image ID")
            image = await asyncio.to_thread(workspace.get_image, image_id)
            if image is None:
                raise AnalysisError(f"firmware image not found: {image_id}")
            svd = self._local_svd() if self._local_svd is not None else None
            outcome = await asyncio.wait_for(
                run_dynamic(image, arguments, self._client, self._saved_project, context, svd),
                timeout=call.timeout,
            )
            if self._project_current is not None and not self._project_current():
                raise AnalysisError("project changed during dynamic analysis")
            if self._local_svd is not None and self._local_svd() != svd:
                raise AnalysisError("local SVD selection changed during dynamic analysis")
            result = outcome.pop("result")
            if not isinstance(result, dict):
                raise AnalysisError("invalid dynamic analysis result")
            outcome["summary"] = summarize_dynamic(result)
            return outcome
        if call.name in (
            "firmware_analyze",
            "firmware_cfg",
            "firmware_paths",
            "firmware_check_path",
            "firmware_reachability",
            "firmware_resolve_indirect",
            "firmware_functions",
            "firmware_decompile",
        ):
            return await self._firmware_analysis(call, workspace)
        if call.name == "firmware_dump_candidates":
            self._firmware_candidates = None
            response = await self._client.request(
                call.method, json.loads(call.params_json), timeout=call.timeout + 5
            )
            token, target, regions = decode_dump_candidates(response)
            self._firmware_candidates = _FirmwareCandidates(
                context.context_id,
                target_epoch,
                token,
                target,
                {item["index"]: item for item in regions},
            )
            summaries: list[JsonValue] = [
                {
                    "index": region["index"],
                    "address": f"0x{region['start']:x}",
                    "length": region["end"] - region["start"],
                    "qualified": region["qualified"],
                    "qualification": region["qualification"],
                    "name": region.get("name") if isinstance(region.get("name"), str) else None,
                }
                for region in regions
            ]
            return {"context_token": token, "regions": summaries}

        arguments = call.tool_call().arguments
        snapshot = self._firmware_candidates
        if (
            snapshot is None
            or snapshot.context_id != context.context_id
            or snapshot.target_epoch != target_epoch
            or arguments["context_token"] != snapshot.token
        ):
            raise ValueError("candidate snapshot is unavailable or stale; request candidates again")
        region_index = arguments["region_index"]
        if not isinstance(region_index, int) or isinstance(region_index, bool):
            raise ValueError("firmware candidate index must be an integer")
        region = snapshot.regions.get(region_index)
        if (
            region is None
            or region["qualified"] is not True
            or region["start"] != arguments["address"]
            or region["end"] - region["start"] != arguments["length"]
        ):
            raise ValueError("requested range does not match a qualified candidate")
        image = await asyncio.wait_for(
            workspace.dump_region(self._client, snapshot.token, region, snapshot.target),
            timeout=call.timeout,
        )
        acquired = image.manifest["regions"][0]
        return {
            "image_id": image.image_id,
            "status": acquired["status"],
            "readable_segments": len(acquired["segments"]),
            "unreadable_blocks": acquired["unreadable"],
        }

    async def _record_firmware_conclusion(
        self,
        call: PreparedCall,
        workspace: FirmwareWorkspace,
        context: TargetContext,
        session: str | None,
    ) -> JsonObject:
        if self._store is None or session is None:
            raise ValueError("an active conversation journal is required to record conclusions")
        arguments = call.tool_call().arguments
        image_id = arguments["image_id"]
        provider = arguments["provider"]
        digest = arguments["analysis_sha256"]
        kind = arguments["entity_kind"]
        entity_id = arguments["entity_id"]
        summary = arguments["summary"]
        confidence = arguments["confidence"]
        evidence = arguments["evidence"]
        svd_digest = arguments.get("svd_sha256", "")
        suggested_name = arguments.get("suggested_name", "")
        if (
            not isinstance(image_id, str)
            or not isinstance(provider, str)
            or not isinstance(digest, str)
            or not isinstance(kind, str)
            or not isinstance(entity_id, str)
            or not isinstance(summary, str)
            or not isinstance(confidence, str)
            or not isinstance(evidence, str)
            or not isinstance(svd_digest, str)
            or not isinstance(suggested_name, str)
        ):
            raise ValueError("invalid conclusion arguments")
        if kind == "peripheral" and (not svd_digest or suggested_name):
            raise ValueError("peripherals require an SVD digest and cannot have a suggested name")
        images = await asyncio.to_thread(workspace.list_images)
        image = next((item for item in images if item.image_id == image_id), None)
        if image is None:
            raise ValueError(f"firmware image not found: {image_id}")
        analysis, actual_digest = await asyncio.to_thread(load_firmware_analysis, image, provider)
        if digest != actual_digest:
            raise ValueError("analysis digest changed; request fresh evidence")
        if kind == "function":
            if re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", entity_id) is None:
                raise ValueError("function identity must be an exact hexadecimal entry address")
            address = int(entity_id, 16)
            if not any(function.start == address for function in analysis.functions):
                raise ValueError("function entry is not present in the analysis")
            entity_id = f"0x{address:x}"
        if svd_digest:
            response = await self._client.request(
                "svd.correlation_snapshot", {"timeout": call.timeout}, timeout=call.timeout + 5
            )
            device, actual_svd = validate_svd_snapshot(response)
            if actual_svd != svd_digest:
                raise ValueError("SVD digest changed; request fresh evidence")
            peripherals = device.get("peripherals")
            if kind == "peripheral" and (
                not isinstance(peripherals, dict) or entity_id not in peripherals
            ):
                raise ValueError("peripheral is not present in the SVD")
        _, final_digest = await asyncio.to_thread(load_firmware_analysis, image, provider)
        if final_digest != digest:
            raise ValueError("analysis changed while recording; request fresh evidence")
        if svd_digest:
            response = await self._client.request(
                "svd.correlation_snapshot", {"timeout": call.timeout}, timeout=call.timeout + 5
            )
            _, final_svd = validate_svd_snapshot(response)
            if final_svd != svd_digest:
                raise ValueError("SVD changed while recording; request fresh evidence")
        if await fetch_target_context(self._client) != context:
            raise ValueError("target context changed while recording; request fresh evidence")
        conclusion = FirmwareConclusionDraft(
            image_id,
            digest,
            svd_digest,
            kind,
            entity_id,
            summary,
            confidence,
            evidence,
            suggested_name,
        )
        record_id = self._store.save_firmware_conclusion(session, context.context_id, conclusion)
        return {
            "image_id": image_id,
            "conclusion_id": record_id,
            "entity_kind": kind,
            "entity_id": entity_id,
            "status": "recorded_unapproved",
        }

    async def _firmware_hardware_evidence(
        self, call: PreparedCall, workspace: FirmwareWorkspace, context: TargetContext
    ) -> JsonObject:
        arguments = call.tool_call().arguments
        image_id, provider = arguments["image_id"], arguments["provider"]
        view, offset, limit = arguments["view"], arguments["offset"], arguments["limit"]
        snapshot = arguments.get("snapshot")
        include_indirect = arguments["include_indirect"]
        if (
            not isinstance(image_id, str)
            or not isinstance(provider, str)
            or not isinstance(view, str)
            or not isinstance(offset, int)
            or not isinstance(limit, int)
            or not isinstance(include_indirect, bool)
            or snapshot is not None
            and not isinstance(snapshot, str)
        ):
            raise ValueError("invalid firmware evidence arguments")
        images = await asyncio.to_thread(workspace.list_images)
        image = next((item for item in images if item.image_id == image_id), None)
        if image is None:
            raise ValueError(f"firmware image not found: {image_id}")
        analysis, digest = await asyncio.to_thread(load_firmware_analysis, image, provider)
        if view == "camelot_exchange":
            if include_indirect:
                raise ValueError("include_indirect applies only to reference and hardware views")
            return await asyncio.to_thread(
                camelot_exchange_page, image, analysis, digest, offset, limit, snapshot
            )
        if include_indirect and view in ("input_sources", "sensitive_operations", "call_paths"):
            raise ValueError("include_indirect applies only to reference and hardware views")
        svd: object = None
        if view not in (
            "references",
            "input_sources",
            "sensitive_operations",
            "call_paths",
            "indirect_references",
            "indirect_failures",
        ):
            svd = await self._client.request(
                "svd.correlation_snapshot", {"timeout": call.timeout}, timeout=call.timeout + 5
            )
            if await fetch_target_context(self._client) != context:
                raise ValueError(
                    "target context changed during SVD capture; request evidence again"
                )
        if view.startswith("indirect_"):
            if include_indirect:
                raise ValueError("include_indirect applies only to the standard evidence views")
            indirect_result, result_digest = await asyncio.to_thread(
                load_indirect_result, image, analysis, digest
            )
            return await asyncio.to_thread(
                firmware_indirect_page,
                analysis,
                digest,
                indirect_result,
                result_digest,
                view,
                offset,
                limit,
                snapshot,
                svd,
            )
        indirect: JsonObject | None = None
        indirect_digest: str | None = None
        if include_indirect:
            indirect, indirect_digest = await asyncio.to_thread(
                load_indirect_result, image, analysis, digest
            )
        return await asyncio.to_thread(
            firmware_evidence_page,
            analysis,
            digest,
            view,
            offset,
            limit,
            snapshot,
            svd,
            indirect,
            indirect_digest,
        )

    async def _firmware_analysis(
        self, call: PreparedCall, workspace: FirmwareWorkspace
    ) -> JsonObject:
        provider = self._analysis_provider
        if provider is None:
            raise AnalysisError("firmware analysis provider is unavailable")
        arguments = call.tool_call().arguments
        images = await asyncio.wait_for(
            asyncio.to_thread(workspace.list_images), timeout=call.timeout
        )
        image = next((item for item in images if item.image_id == arguments["image_id"]), None)
        if image is None:
            raise AnalysisError(f"firmware image not found: {arguments['image_id']}")
        if call.name in {
            "firmware_cfg",
            "firmware_paths",
            "firmware_check_path",
            "firmware_reachability",
        } and not isinstance(provider, AnalysisPathProvider):
            raise AnalysisError(
                f"analysis provider {provider.provider_id!r} does not support angr path analysis"
            )
        if call.name in {"firmware_analyze", "firmware_cfg"}:
            result = await asyncio.wait_for(
                asyncio.to_thread(provider.analyze, image), timeout=call.timeout
            )
            functions = result.get("functions")
            if not isinstance(functions, list):
                raise AnalysisError("analysis provider returned a result without functions")
            if call.name == "firmware_cfg":
                cfg = import_provider_result(result)
                base_path = image.directory / "analysis" / f"{provider.provider_id}-v1.json"
                if base_path.is_symlink():
                    raise AnalysisError("analysis result path must not be a symbolic link")
                if base_path.exists():
                    base, _ = await asyncio.to_thread(
                        load_firmware_analysis, image, provider.provider_id
                    )
                    validate_cfg_results(base, ((cfg, ""),))
                result_file = await asyncio.to_thread(
                    save_cfg_result, image, provider.provider_id, result
                )
                if not base_path.exists():
                    await asyncio.to_thread(
                        save_analysis_result, image, provider.provider_id, result
                    )
            else:
                result_file = await asyncio.to_thread(
                    save_analysis_result, image, provider.provider_id, result
                )
            program = result.get("program")
            language = program.get("language_id") if isinstance(program, dict) else None
            result_sha256 = await asyncio.to_thread(
                lambda: hashlib.sha256(result_file.read_bytes()).hexdigest()
            )
            return {
                "image_id": image.image_id,
                "provider": provider.provider_id,
                "functions": len(functions),
                "language_id": language if isinstance(language, str) else None,
                "result_file": result_file.name,
                "result_sha256": result_sha256,
                "snapshot_file": (
                    result_file.name
                    if call.name == "firmware_cfg"
                    else f"{provider.provider_id}-snapshot-{result_sha256}.json"
                ),
                "limitations": result.get("limitations", []),
            }
        if call.name in {"firmware_paths", "firmware_check_path", "firmware_reachability"}:
            if not isinstance(provider, AnalysisPathProvider):
                raise AnalysisError("angr path analysis is unavailable")
            operation = {
                "firmware_paths": "paths",
                "firmware_check_path": "check-path",
                "firmware_reachability": "reachability",
            }[call.name]
            return await asyncio.wait_for(
                asyncio.to_thread(provider.explore_paths, image, operation, arguments),
                timeout=call.timeout,
            )
        if call.name == "firmware_resolve_indirect":
            if not isinstance(provider, AnalysisIndirectProvider):
                raise AnalysisError(
                    f"analysis provider {provider.provider_id!r} does not support "
                    "indirect reference reconstruction"
                )
            analysis, digest = await asyncio.to_thread(
                load_firmware_analysis, image, provider.provider_id
            )
            scan = await asyncio.wait_for(
                asyncio.to_thread(provider.resolve_indirect, image), timeout=call.timeout
            )
            await asyncio.to_thread(save_indirect_result, image, analysis, digest, scan)
            _, indirect_sha256 = await asyncio.to_thread(
                load_indirect_result, image, analysis, digest
            )
            references, failures = scan["references"], scan["failures"]
            if not isinstance(references, list) or not isinstance(failures, list):
                raise AnalysisError("indirect analysis returned an invalid scan summary")
            return {
                "image_id": image.image_id,
                "provider": provider.provider_id,
                "indirect_sha256": indirect_sha256,
                "snapshot_file": f"{provider.provider_id}-indirect-snapshot-{indirect_sha256}.json",
                "references": len(references),
                "functions_total": scan["functions_total"],
                "functions_scanned": scan["functions_scanned"],
                "unresolved_expressions": scan["unresolved_expressions"],
                "failure_count": len(failures),
                "truncation_reason": scan["truncation_reason"],
                "result_file": f"{provider.provider_id}-indirect-v1.json",
                "note": (
                    "Static candidates assume snapshot contents and do not prove execution. "
                    "Use indirect evidence views for provenance and scan failures."
                ),
            }
        if not isinstance(provider, AnalysisInteractionProvider):
            raise AnalysisError(
                f"analysis provider {provider.provider_id!r} does not support "
                "interactive reverse engineering"
            )
        if call.name == "firmware_functions":
            filter_text = arguments.get("filter", "")
            if not isinstance(filter_text, str):
                raise ValueError("function filter must be text")
            entries, truncated = await asyncio.wait_for(
                asyncio.to_thread(provider.list_functions, image, filter_text), timeout=call.timeout
            )
            return {
                "image_id": image.image_id,
                "functions": list(entries),
                "truncated": truncated,
            }
        address = arguments["address"]
        if not isinstance(address, int) or isinstance(address, bool):
            raise ValueError("function address must be an integer")
        decompilation = await asyncio.wait_for(
            asyncio.to_thread(provider.decompile, image, f"0x{address:x}"), timeout=call.timeout
        )
        return {
            "image_id": image.image_id,
            "address": f"0x{address:x}",
            "decompilation": decompilation,
        }

    async def _download(self, call: PreparedCall) -> ToolResult:
        filename = call.tool_call().arguments["filename"]
        if not isinstance(filename, str):
            return _failure(call.call_id, "workspace download requires a filename")
        directory: Path | None = None
        completed = False
        try:
            directory = Path(mkdtemp(prefix="pygdb-download-"))
            async with asyncio.timeout(call.timeout + 5):
                path, size = await download_workspace_file(
                    self._client,
                    filename,
                    directory,
                    timeout=call.timeout + 5,
                    max_bytes=AGENT_DOWNLOAD_MAX_BYTES,
                )
            completed = True
        except ValueError as error:
            return _failure(call.call_id, f"workspace download failed: {error}")
        except (RpcError, OSError, ConnectionClosed) as error:
            return _failure(call.call_id, f"workspace download failed: {type(error).__name__}")
        finally:
            if directory is not None and not completed:
                try:
                    directory.rmdir()
                except FileNotFoundError:
                    pass
        return _result(
            call.call_id,
            {"filename": filename, "local_path": str(path), "size": size},
            False,
        )

    async def _approve(
        self, plan: ActionPlan, context: TargetContext, decision: PolicyDecision
    ) -> None:
        if self._approver is None:
            raise GatewayError("no auditor approver configured", decision=decision)
        request = create_approval_request(
            plan,
            context,
            decision,
            knowledge_enabled=self._knowledge is not None,
            skills_enabled=self._skills is not None,
            firmware_enabled=self._firmware_workspace is not None,
            firmware_analysis_enabled=(
                self._firmware_workspace is not None and self._analysis_provider is not None
            ),
        )
        deadline = asyncio.get_running_loop().time() + self._approval_timeout
        try:
            response = await asyncio.wait_for(
                self._approver(request), timeout=self._approval_timeout
            )
        except TimeoutError as error:
            raise GatewayError("auditor approval expired", decision=decision) from error
        if asyncio.get_running_loop().time() >= deadline:
            raise GatewayError("auditor approval expired", decision=decision)
        if (
            response.request_id != request.request_id
            or response.digest != request.digest
            or response.approved is not True
        ):
            raise GatewayError(
                "auditor rejected the plan or returned a mismatched approval", decision=decision
            )
