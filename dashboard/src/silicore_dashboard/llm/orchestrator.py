# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded agent loop between an untrusted provider and the policy-gated gateway."""

import asyncio
from collections.abc import Callable
from dataclasses import asdict, dataclass
import json
import math
import re
import time
from typing import Any, Literal
from uuid import uuid4

from websockets.exceptions import ConnectionClosed

from silicore_dashboard.metrics import MetricsRecorder, estimated_tokens
from silicore_dashboard.rpc import RpcError

from .confidentiality import Redactor
from .context import RpcRequester, TargetContextError, fetch_target_context
from .contracts import ActionPlan, JsonObject, PlannedAction, TargetContext, ToolCall, ToolResult
from .composites.core import bound_disclosed_core_result
from .gateway import MAX_RESULT_BYTES, GatewayCancelledError, GatewayError, ToolGateway
from .project.details import bound_disclosed_details
from .provider import (
    GenerationReport,
    LlmSession,
    PromptComposition,
    ProviderCancelledError,
    ProviderError,
    ProviderInput,
    TextDelta,
    ToolCallProposed,
    ToolResults,
    TurnFinished,
    UserPrompt,
)
from .store import ContextStore, EntryKind
from .tools import ToolCatalogue, ToolValidationError

MAX_RATIONALE_CHARS = 4000
_TEXTUAL_TOOL_START = re.compile(r'\{\s*"tool_calls"\s*:\s*\[')

type RunReason = Literal["completed", "cancelled", "budget_exhausted", "timeout", "provider_error"]


class OrchestratorError(RuntimeError):
    """The orchestrator cannot accept this request in its current state."""


@dataclass(frozen=True)
class AgentBudget:
    """Limits applied to one auditor request, including all its tool rounds."""

    max_tool_rounds: int = 8
    max_tool_calls: int = 32
    max_calls_per_round: int = 8
    max_output_chars: int = 64_000
    max_prompt_chars: int = 16_000
    turn_timeout: float = 300.0

    def __post_init__(self) -> None:
        """Reject non-positive, non-integer or non-finite limits."""
        limits = (
            self.max_tool_rounds,
            self.max_tool_calls,
            self.max_calls_per_round,
            self.max_output_chars,
            self.max_prompt_chars,
        )
        if any(isinstance(limit, bool) or not isinstance(limit, int) for limit in limits):
            raise ValueError("budget limits must be integers")
        if any(limit < 1 for limit in limits):
            raise ValueError("budget limits must be positive")
        timeout = self.turn_timeout
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("turn_timeout must be finite and positive")


@dataclass(frozen=True)
class RunOutcome:
    """Why a request stopped, with the resources it consumed."""

    reason: RunReason
    message: str
    rounds: int
    tool_calls: int
    output_chars: int


@dataclass(frozen=True)
class AgentText:
    """Streamed assistant text, to be rendered literally."""

    text: str


@dataclass(frozen=True)
class AgentPlan:
    """A proposed chain submitted to the gateway; not an authorization."""

    plan: ActionPlan


@dataclass(frozen=True)
class AgentToolResults:
    """Observations returned to the provider, including non-executed calls."""

    results: tuple[ToolResult, ...]


@dataclass(frozen=True)
class AgentNotice:
    """Local orchestrator information for the auditor."""

    message: str
    error: bool = False


@dataclass(frozen=True)
class AgentRunFinished:
    """Final event of a request."""

    outcome: RunOutcome


@dataclass(frozen=True)
class AgentGeneration:
    """Token counts and timing of one provider turn, without its content.

    Attributes
    ----------
    prompt_tokens, completion_tokens, cached_tokens : int or None
        Tokens reported by the provider, or None when it did not report them.
    ttft_s : float or None
        Seconds to the first streamed output, measured by the provider adapter
        when it reports the turn, otherwise by the orchestrator.
    duration_s : float
        Seconds the turn took, as measured by the provider adapter when available.
    prefill_tps, decode_tps : float or None
        Uncached prompt tokens per second until the first output, and completion
        tokens per second afterwards; None without reported tokens.
    """

    prompt_tokens: int | None
    completion_tokens: int | None
    cached_tokens: int | None
    ttft_s: float | None
    duration_s: float
    prefill_tps: float | None
    decode_tps: float | None

    @property
    def usage_available(self) -> bool:
        """Return whether the provider reported the prompt and completion tokens."""
        return self.prompt_tokens is not None and self.completion_tokens is not None


type AgentEvent = (
    AgentText | AgentPlan | AgentToolResults | AgentNotice | AgentRunFinished | AgentGeneration
)
type AgentSink = Callable[[AgentEvent], None]


@dataclass
class _Usage:
    rounds: int = 0
    tool_calls: int = 0
    output_chars: int = 0
    requests: int = 0
    reported: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    context_refreshes: int = 0


@dataclass(frozen=True)
class _Turn:
    text: str
    calls: tuple[ToolCall, ...]
    reason: Literal["completed", "tool_calls"]


@dataclass
class _Generation:
    started: float
    first_output_s: float | None = None
    report: GenerationReport | None = None

    def measured(self, ended: float) -> AgentGeneration:
        report = self.report
        if report is None:
            return AgentGeneration(
                None, None, None, self.first_output_s, ended - self.started, None, None
            )
        prompt, completion = report.prompt_tokens, report.completion_tokens
        cached, first_output = report.cached_prompt_tokens, report.first_output_s
        prefill = decode = None
        if prompt is not None and first_output:
            prefill = (prompt - (cached or 0)) / first_output
        decoding = None if first_output is None else report.duration_s - first_output
        if completion is not None and completion > 1 and decoding is not None and decoding > 0:
            decode = (completion - 1) / decoding
        return AgentGeneration(
            prompt, completion, cached, first_output, report.duration_s, prefill, decode
        )


class _Stop(Exception):
    def __init__(self, reason: RunReason, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


def _not_executed(call_id: str, reason: str) -> ToolResult:
    content = json.dumps({"error": reason, "executed": False}, ensure_ascii=True)
    return ToolResult(call_id, content, is_error=True)


def _textual_tool_envelope(text: str) -> bool:
    decoder = json.JSONDecoder()
    for match in re.finditer(r"(?m)^[ \t]*\{", text):
        if text[: match.start()].count("```") % 2:
            continue
        start = text.index("{", match.start(), match.end())
        try:
            value, end = decoder.raw_decode(text, start)
        except json.JSONDecodeError:
            if not _TEXTUAL_TOOL_START.match(text, start):
                continue
            candidate = text[start:].strip()
            if (
                re.search(r'"name"\s*:\s*"[^"\r\n]+"', candidate)
                and re.search(r'"arguments"\s*:\s*\{', candidate)
                and re.search(r'\]\s*,\s*"content"\s*:', candidate)
                and candidate.endswith("}")
            ):
                return True
            continue
        if not isinstance(value, dict):
            continue
        remainder = text[end:].strip()
        if remainder not in ("", "```") and _TEXTUAL_TOOL_START.match(remainder) is None:
            continue
        calls = value.get("tool_calls")
        if (
            set(value) == {"tool_calls", "content"}
            and isinstance(value["content"], str)
            and isinstance(calls, list)
            and calls
            and all(
                isinstance(call, dict)
                and isinstance(call.get("id"), str)
                and bool(call["id"])
                and isinstance(call.get("name", call.get("name=")), str)
                and bool(call.get("name", call.get("name=")))
                and isinstance(call.get("arguments"), dict)
                for call in calls
            )
        ):
            return True
    return False


class AgentOrchestrator:
    """Run auditor requests one at a time, never executing tools outside the gateway.

    The provider only receives the session; the gateway, its transport, the
    approval callback and the store stay local. Every proposed call receives a
    result: an observation, or an explicit non-execution error the model can use.
    """

    def __init__(
        self,
        session: LlmSession,
        gateway: ToolGateway,
        context: TargetContext,
        *,
        sink: AgentSink,
        budget: AgentBudget | None = None,
        store: ContextStore | None = None,
        context_client: RpcRequester | None = None,
        redactor: Redactor | None = None,
        knowledge_enabled: bool = False,
        skills_enabled: bool = False,
        firmware_enabled: bool = False,
        firmware_analysis_enabled: bool = False,
        metrics: MetricsRecorder | None = None,
    ) -> None:
        """Bind one provider conversation to its gateway, target snapshot and sinks.

        A ``redactor`` masks prompts and observations before disclosure; the
        sink and the local store keep the unmasked values for the auditor.
        ``metrics`` receives the size of each provider input and, when the
        provider reports it, the composition of each request.
        """
        self._session = session
        self._gateway = gateway
        self._context = context
        self._sink = sink
        self._budget = budget or AgentBudget()
        self._store = store
        self._context_client = context_client
        self._redactor = redactor
        self._metrics = MetricsRecorder() if metrics is None else metrics
        self._catalogue = ToolCatalogue(
            include_knowledge=knowledge_enabled,
            include_skills=skills_enabled,
            include_firmware=firmware_enabled,
            include_firmware_analysis=firmware_analysis_enabled,
        )
        self._task: asyncio.Task[Any] | None = None
        self._cancel_requested = False
        self._unanswered: tuple[str, ...] = ()
        self._requires_new_session = False
        self._closed = False
        if store is not None:
            store.save_context(session.session_id, context)

    @property
    def context(self) -> TargetContext:
        """Return the snapshot to which new plans are bound."""
        return self._context

    @property
    def running(self) -> bool:
        """Return whether a request is in progress."""
        return self._task is not None

    @property
    def requires_new_session(self) -> bool:
        """Return whether calls were left unanswered, making this conversation unusable."""
        return self._requires_new_session

    async def submit(self, text: str, *, recollection: str | None = None) -> RunOutcome:
        """Process one auditor request until completion, cancellation or a budget limit.

        A ``recollection`` of an earlier conversation precedes the request in the
        first prompt only; it is journaled as a summary and grants nothing.
        """
        if self._closed:
            raise OrchestratorError("orchestrator is closed")
        if self._requires_new_session:
            raise OrchestratorError("conversation has unanswered tool calls; open a new session")
        if self._task is not None:
            raise OrchestratorError("a request is already running")
        if not isinstance(text, str) or not text.strip():
            raise ValueError("prompt must be a non-empty string")
        if len(text) > self._budget.max_prompt_chars:
            raise ValueError(f"prompt exceeds {self._budget.max_prompt_chars} characters")
        if recollection is not None and not isinstance(recollection, str):
            raise ValueError("recollection must be a string")
        task = asyncio.current_task()
        if task is None:
            raise OrchestratorError("submit must run inside an asyncio task")
        self._task = task
        self._cancel_requested = False
        usage = _Usage()
        started = time.perf_counter()
        try:
            try:
                reason, message = await self._run(text, usage, recollection)
            except _Stop as stop:
                reason, message = stop.reason, stop.message
            except asyncio.CancelledError:
                if not self._cancel_requested:
                    raise
                task.uncancel()
                reason, message = "cancelled", "request cancelled by the auditor"
            if self._unanswered:
                message += "; proposed calls were left unanswered, a new session is required"
            if reason != "completed":
                self._record(EntryKind.ERROR, {"reason": reason, "message": message})
            outcome = RunOutcome(
                reason, message, usage.rounds, usage.tool_calls, usage.output_chars
            )
            complete = usage.reported == usage.requests
            self._metrics.record(
                "agent.run",
                duration_s=time.perf_counter() - started,
                session=self._session.session_id,
                reason=reason,
                requests=usage.requests,
                rounds=usage.rounds,
                tool_calls=usage.tool_calls,
                output_chars=usage.output_chars,
                usage_complete=complete,
                prompt_tokens=usage.prompt_tokens if complete else None,
                completion_tokens=usage.completion_tokens if complete else None,
                context_refreshes=usage.context_refreshes,
            )
            self._sink(AgentRunFinished(outcome))
            return outcome
        finally:
            if self._unanswered:
                self._requires_new_session = True
                self._unanswered = ()
            self._task = None

    async def cancel(self) -> None:
        """Interrupt the active request; started target operations are not rolled back."""
        task = self._task
        if task is None or self._cancel_requested:
            return
        self._cancel_requested = True
        task.cancel()
        await self._session.cancel()

    async def close(self) -> None:
        """Cancel any request and close the provider session idempotently."""
        if self._closed:
            return
        self._closed = True
        await self.cancel()
        await self._session.close()

    async def _run(
        self, text: str, usage: _Usage, recollection: str | None
    ) -> tuple[RunReason, str]:
        if recollection:
            self._record(EntryKind.SUMMARY, {"text": recollection})
            text_to_send = f"{recollection}\n\nCurrent auditor request:\n{text}"
        else:
            text_to_send = text
        self._record(EntryKind.USER, {"text": text})
        message: ProviderInput = UserPrompt(self._disclose_text(text_to_send))
        final_turn = False
        retried_textual_call = False
        while True:
            self._record_input(message, usage.rounds, len(recollection or ""))
            turn = await self._stream_turn(message, usage)
            if turn.reason == "completed":
                if usage.tool_calls and _textual_tool_envelope(turn.text):
                    notice = (
                        "The provider printed a tool-call envelope as text; it was not executed."
                    )
                    if final_turn:
                        return "budget_exhausted", notice
                    if retried_textual_call:
                        return "provider_error", notice
                    retried_textual_call = True
                    self._sink(AgentNotice(notice + " Requesting one corrected response.", True))
                    self._record(
                        EntryKind.ERROR, {"reason": "textual_tool_call", "message": notice}
                    )
                    message = UserPrompt(
                        "Your last response contained a textual tool-call JSON envelope. "
                        "No call in that text was executed. If a tool is needed, propose it "
                        "through the native tool-calling interface; otherwise provide the final "
                        "answer. Do not output tool-call JSON as text."
                    )
                    continue
                if final_turn:
                    if not turn.text.strip():
                        return "budget_exhausted", "tool budget exhausted; no final answer"
                    return "budget_exhausted", "tool budget exhausted; answered without tools"
                if not turn.text.strip():
                    return "provider_error", "provider supplied no final answer"
                return "completed", "request completed"
            if final_turn:
                return "budget_exhausted", "provider kept proposing tools after budget exhaustion"
            usage.rounds += 1
            calls = turn.calls
            if (
                usage.rounds > self._budget.max_tool_rounds
                or usage.tool_calls + len(calls) > self._budget.max_tool_calls
            ):
                final_turn = True
                reason = (
                    "tool budget exhausted; conclude without further tool calls. "
                    "Report only observations already obtained and identify missing values; "
                    "do not guess values for calls that were not executed."
                )
                results = tuple(_not_executed(call.call_id, reason) for call in calls)
                self._sink(AgentNotice("Tool budget exhausted; requesting a final answer", True))
            elif len(calls) > self._budget.max_calls_per_round:
                reason = f"too many calls in one round (max {self._budget.max_calls_per_round})"
                results = tuple(_not_executed(call.call_id, reason) for call in calls)
            else:
                usage.tool_calls += len(calls)
                results = await self._execute(turn, usage)
            self._report(results)
            message = ToolResults(self._disclose_results(results, calls))

    async def _stream_turn(self, message: ProviderInput, usage: _Usage) -> _Turn:
        generation = _Generation(time.perf_counter())
        usage.requests += 1
        with self._metrics.span(
            "llm.generation", session=self._session.session_id, round_index=usage.rounds
        ) as span:
            turn = await self._collect_turn(message, usage, generation)
            measured = generation.measured(time.perf_counter())
            span.set(
                usage_available=measured.usage_available,
                prompt_tokens=measured.prompt_tokens,
                completion_tokens=measured.completion_tokens,
                cached_tokens=measured.cached_tokens,
                ttft_s=measured.ttft_s,
                provider_duration_s=None if generation.report is None else measured.duration_s,
                prefill_tps=measured.prefill_tps,
                decode_tps=measured.decode_tps,
                finish=turn.reason,
                tool_calls=len(turn.calls),
                output_chars=len(turn.text),
            )
        if measured.usage_available:
            usage.reported += 1
            usage.prompt_tokens += measured.prompt_tokens or 0
            usage.completion_tokens += measured.completion_tokens or 0
        self._sink(measured)
        return turn

    async def _collect_turn(
        self, message: ProviderInput, usage: _Usage, generation: _Generation
    ) -> _Turn:
        self._unanswered = ()
        parts: list[str] = []
        calls: list[ToolCall] = []
        finished: TurnFinished | None = None
        stream = self._session.stream(message)
        try:
            async with asyncio.timeout(self._budget.turn_timeout):
                async for event in stream:
                    if finished is not None:
                        raise _Stop("provider_error", "provider sent events after TurnFinished")
                    if generation.first_output_s is None and isinstance(
                        event, (TextDelta, ToolCallProposed)
                    ):
                        generation.first_output_s = time.perf_counter() - generation.started
                    if isinstance(event, TextDelta):
                        usage.output_chars += len(event.text)
                        if usage.output_chars > self._budget.max_output_chars:
                            await self._session.cancel()
                            self._record_text(parts)
                            raise _Stop("budget_exhausted", "assistant output budget exhausted")
                        parts.append(event.text)
                        self._sink(AgentText(event.text))
                    elif isinstance(event, ToolCallProposed):
                        if any(call.call_id == event.call.call_id for call in calls):
                            raise _Stop("provider_error", "provider reused a tool call ID")
                        calls.append(event.call)
                    elif isinstance(event, TurnFinished):
                        finished = event
                    elif isinstance(event, PromptComposition):
                        self._record_prompt(event, usage.rounds)
                    elif isinstance(event, GenerationReport):
                        generation.report = event
                    else:
                        raise _Stop("provider_error", "provider sent an unknown event")
        except TimeoutError as error:
            await self._session.cancel()
            self._record_text(parts)
            raise _Stop("timeout", "provider turn timed out") from error
        except ProviderCancelledError as error:
            self._record_text(parts)
            if self._cancel_requested:
                raise asyncio.CancelledError() from error
            raise _Stop("provider_error", f"provider cancelled the turn: {error}") from error
        except ProviderError as error:
            self._record_text(parts)
            raise _Stop("provider_error", f"provider failed: {error}") from error
        except asyncio.CancelledError:
            self._record_text(parts)
            raise
        finally:
            closer = getattr(stream, "aclose", None)
            if closer is not None:
                await closer()
        text = "".join(parts)
        self._record_text(parts)
        if finished is None:
            raise _Stop("provider_error", "provider stream ended without TurnFinished")
        if (finished.reason == "tool_calls") != bool(calls):
            raise _Stop("provider_error", "finish reason does not match proposed tool calls")
        for call in calls:
            self._record(
                EntryKind.TOOL_CALL,
                {"call_id": call.call_id, "name": call.name, "arguments": call.arguments},
            )
        self._unanswered = tuple(call.call_id for call in calls)
        return _Turn(text, tuple(calls), finished.reason)

    async def _execute(self, turn: _Turn, usage: _Usage) -> tuple[ToolResult, ...]:
        round_number = usage.rounds
        invalid: dict[str, str] = {}
        for call in turn.calls:
            try:
                self._catalogue.prepare(call)
            except ToolValidationError as error:
                invalid[call.call_id] = f"invalid call: {error}"
        if invalid:
            return tuple(
                _not_executed(
                    call.call_id,
                    invalid.get(call.call_id, "plan contains invalid calls; nothing executed"),
                )
                for call in turn.calls
            )
        plan = ActionPlan(
            uuid4().hex,
            self._context.context_id,
            turn.text[:MAX_RATIONALE_CHARS] or "No rationale was provided by the model.",
            tuple(PlannedAction(call, f"Agent tool round {round_number}") for call in turn.calls),
        )
        self._sink(AgentPlan(plan))
        try:
            results = await self._gateway.execute(
                plan,
                self._context,
                session=self._session.session_id,
                round_index=round_number,
            )
            reason = "not executed: the chain stopped after a failed operation"
        except GatewayCancelledError as error:
            self._report(error.results)
            if error.pending_call_id is not None:
                self._sink(
                    AgentNotice(
                        f"Call {error.pending_call_id} may still complete on the target", True
                    )
                )
            raise
        except GatewayError as error:
            results = error.results
            reason = f"not executed: {error}"
            if error.decision is None:
                if await self._refresh_context(round_number):
                    usage.context_refreshes += 1
        done = {result.call_id for result in results}
        return results + tuple(
            _not_executed(call.call_id, reason) for call in turn.calls if call.call_id not in done
        )

    async def _refresh_context(self, round_index: int) -> bool:
        if self._context_client is None:
            return False
        try:
            with self._metrics.span(
                "agent.context_refresh", session=self._session.session_id, round_index=round_index
            ) as span:
                context = await fetch_target_context(self._context_client)
                span.set(changed=context != self._context)
        except (RpcError, OSError, ConnectionClosed, TargetContextError) as error:
            self._sink(AgentNotice(f"Cannot refresh target context: {error}", True))
            return True
        if context == self._context:
            return True
        if self._store is not None:
            self._store.save_context(self._session.session_id, context)
        self._context = context
        self._sink(AgentNotice(f"Target context changed; new plans use {context.context_id}"))
        return True

    def _record_input(self, message: ProviderInput, round_index: int, recollection: int) -> None:
        if isinstance(message, UserPrompt):
            self._metrics.record(
                "agent.input",
                session=self._session.session_id,
                round_index=round_index,
                kind="prompt",
                chars=len(message.text),
                items=1,
                recollection_chars=recollection,
            )
            return
        self._metrics.record(
            "agent.input",
            session=self._session.session_id,
            round_index=round_index,
            kind="tool_results",
            chars=sum(len(result.content) for result in message.results),
            items=len(message.results),
            errors=sum(result.is_error for result in message.results),
        )

    def _record_prompt(self, prompt: PromptComposition, round_index: int) -> None:
        self._metrics.record(
            "llm.prompt",
            session=self._session.session_id,
            round_index=round_index,
            messages=prompt.messages,
            system_bytes=prompt.system_bytes,
            history_bytes=prompt.history_bytes,
            input_bytes=prompt.input_bytes,
            tool_schema_bytes=prompt.tool_schema_bytes,
            request_bytes=prompt.request_bytes,
            estimated_tokens=estimated_tokens(prompt.request_bytes),
            estimated=True,
        )

    def _disclose_text(self, text: str) -> str:
        if self._redactor is None:
            return text
        masked, count = self._redactor.text(text)
        self._notify_redactions(count)
        return masked

    def _disclose_results(
        self, results: tuple[ToolResult, ...], calls: tuple[ToolCall, ...]
    ) -> tuple[ToolResult, ...]:
        if self._redactor is not None:
            masked = [self._redactor.result(result) for result in results]
            self._notify_redactions(sum(count for _, count in masked))
            results = tuple(result for result, _ in masked)
        project_ids = {
            call.call_id
            for call in calls
            if call.name
            in (
                "project_details",
                "project_firmware_functions",
                "project_camelot_exchange",
            )
        }
        composite_ids = {
            call.call_id
            for call in calls
            if call.name
            in (
                "inspect_core",
                "inspect_peripheral",
                "inspect_fault",
                "investigate_function",
                "investigate_peripheral",
            )
            or (
                call.name == "target_inspect"
                and isinstance(call.arguments, dict)
                and call.arguments.get("operation") in ("core", "peripheral_inspect")
            )
        }
        bounded: list[ToolResult] = []
        for result in results:
            disclosed = bound_disclosed_details(result) if result.call_id in project_ids else result
            if result.call_id in composite_ids:
                disclosed = bound_disclosed_core_result(disclosed, MAX_RESULT_BYTES)
            if disclosed != result:
                message = (
                    "Project metadata exceeded the disclosure limit after masking; "
                    "the provider received a shorter page or an error."
                    if result.call_id in project_ids
                    else "Composite inspection exceeded the disclosure limit after masking; "
                    "the provider received a shortened result or an error."
                )
                self._sink(AgentNotice(message, True))
            bounded.append(disclosed)
        return tuple(bounded)

    def _notify_redactions(self, count: int) -> None:
        if count:
            self._sink(AgentNotice(f"Redacted {count} value(s) before disclosure to the provider"))

    def _report(self, results: tuple[ToolResult, ...]) -> None:
        if not results:
            return
        for result in results:
            self._record(EntryKind.TOOL_RESULT, asdict(result))
        self._sink(AgentToolResults(results))

    def _record_text(self, parts: list[str]) -> None:
        if parts:
            self._record(EntryKind.ASSISTANT, {"text": "".join(parts)})
            parts.clear()

    def _record(self, kind: EntryKind, payload: JsonObject) -> None:
        if self._store is not None:
            self._store.append(self._session.session_id, kind, payload, self._context.context_id)
