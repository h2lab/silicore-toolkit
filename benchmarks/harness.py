# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

r"""Run benchmark scenarios headlessly through the dashboard agent and record their metrics.

Usage::

    python benchmarks/harness.py ws://silicore-farm:1235 \
        --openai-url http://silicore-llm:8080/v1 --openai-model qwen3-coder \
        --scenarios scenarios.py --metrics campaign.jsonl --readable 0x08000000:0x400000

Each run drives the dashboard's :class:`AgentController` with a fresh audit
context, on a board reset and halted by ``--prepare`` commands, and approves
tool plans with :class:`BenchApprover`. The run ends with a ``bench.run``
metrics record, the contract read by ``report.py``.

A cold run starts the system message with a unique nonce, so the model server
has no reusable prompt prefix. A warm run follows a discarded run of the same
scenario with the same nonce. Runs are shuffled with a recorded seed and the
campaign starts with a discarded run that warms the connections.
"""

import argparse
import asyncio
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
import importlib.util
import json
import os
from pathlib import Path
import random
import re
import sys
import time
from typing import Any, Self
from uuid import uuid4

from websockets.exceptions import ConnectionClosed

from silicore_dashboard.audit import AuditContextManager
from silicore_dashboard.llm.approval import ApprovalRequest, ApprovalResponse
from silicore_dashboard.llm.context import RpcRequester
from silicore_dashboard.llm.contracts import JsonObject, TargetContext, ToolDefinition
from silicore_dashboard.llm.controller import (
    AgentController,
    AgentControllerError,
    AgentSettings,
    OpenedSession,
)
from silicore_dashboard.llm.knowledge import KnowledgeClient, KnowledgeError, read_knowledge_token
from silicore_dashboard.llm.openai_compat import OpenAiConfig, OpenAiProvider
from silicore_dashboard.llm.orchestrator import (
    AgentBudget,
    AgentEvent,
    AgentGeneration,
    AgentPlan,
    AgentText,
    AgentToolResults,
    RunOutcome,
)
from silicore_dashboard.llm.provider import LlmProvider, LlmSession, ProviderError, ProviderStatus
from silicore_dashboard.metrics import JsonlMetricsRecorder, MetricsError, MetricsRecorder
from silicore_dashboard.rpc import JsonRpcClient, RpcError

CONDITIONS = ("cold", "warm")
NONCE_FORMAT = "Benchmark run {}.\n\n"
DEFAULT_SETUP = ("svd load",)
DEFAULT_PREPARE = ("monitor reset halt",)
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_OBSERVE = "observe"
_READ_MEMORY = "read_memory"

# A run failing with one of these errors is recorded as unsuccessful and the
# campaign continues; preparation failures abort it with BenchError instead.
_RUN_ERRORS = (
    AgentControllerError,
    ProviderError,
    RpcError,
    OSError,
    ConnectionClosed,
    TimeoutError,
    ValueError,
)


class BenchError(RuntimeError):
    """The campaign cannot continue; the message is safe to display."""


class OracleError(ValueError):
    """An oracle could not read the target state; the run is recorded as failed."""


def mi_field(reply: object, name: str) -> str:
    """Return the first ``name="value"`` string of a successful ``mi.execute`` reply.

    Parameters
    ----------
    reply : object
        Response of the ``mi.execute`` server method, whose ``record`` field
        holds the raw GDB/MI result record.
    name : str
        Result variable name, for example ``contents`` or ``value``.

    Returns
    -------
    str
        The value, with MI escapes left as they are.

    Raises
    ------
    OracleError
        When the command failed or its record has no such field.
    """
    if not isinstance(reply, Mapping) or reply.get("class") != "done":
        raise OracleError(f"MI command failed: {reply!r:.200}")
    record = reply.get("record")
    pattern = rf'(?:^|[,{{\[]){re.escape(name)}="((?:[^"\\]|\\.)*)"'
    match = re.search(pattern, record) if isinstance(record, str) else None
    if match is None:
        raise OracleError(f"MI record has no {name} field")
    return match.group(1)


@dataclass(frozen=True)
class AddressRange:
    """Half-open byte range ``[start, end)`` whose reads the benchmark approves."""

    start: int
    end: int

    def __post_init__(self) -> None:
        """Reject empty, reversed or out-of-space ranges."""
        if not 0 <= self.start < self.end <= 2**64:
            raise ValueError("address range must satisfy 0 <= start < end <= 2**64")

    @classmethod
    def parse(cls, text: str) -> Self:
        """Parse ``START:SIZE``, both integers in any Python base notation.

        Raises
        ------
        ValueError
            When the text is not two integers or the range is invalid.
        """
        start, separator, size = text.partition(":")
        if not separator:
            raise ValueError(f"expected START:SIZE, got {text!r}")
        first = int(start, 0)
        return cls(first, first + int(size, 0))

    def covers(self, start: int, length: int) -> bool:
        """Return whether ``[start, start + length)`` lies inside this range."""
        return self.start <= start and start + length <= self.end


@dataclass(frozen=True)
class ApprovalDecision:
    """Benchmark decision on one plan, with the rule that produced it."""

    approved: bool
    reason: str
    tool: str | None = None


def decide(payload: Mapping[str, Any], readable: Sequence[AddressRange]) -> ApprovalDecision:
    """Apply the benchmark approval rules to a frozen approval payload.

    A plan is approved only when every step only observes, or is a
    ``memory_read`` or prepared ``svd_read_register`` inside one of the
    ``readable`` ranges. Effects come from the tool catalogue in the
    normalized plan, never from the model.

    Parameters
    ----------
    payload : Mapping[str, Any]
        Decoded ``ApprovalRequest.payload_json``, built by the dashboard.
    readable : Sequence[AddressRange]
        Ranges whose memory reads are approved.

    Returns
    -------
    ApprovalDecision
        ``reason`` is ``allowed``, ``read_outside`` or the first denied effect
        in alphabetical order, with the tool of the first denied step.
    """
    for step in payload["plan"]["steps"]:
        call = step["call"]
        name = str(call["name"])
        kinds = {str(effect) for effect in step["effects"]}
        if kinds <= {_OBSERVE}:
            continue
        if kinds == {_READ_MEMORY} and name in ("memory_read", "svd_read_register"):
            address, length = call["arguments"].get("address"), call["arguments"].get("length")
            if (
                isinstance(address, int)
                and not isinstance(address, bool)
                and isinstance(length, int)
                and not isinstance(length, bool)
                and length > 0
                and any(span.covers(address, length) for span in readable)
            ):
                continue
            return ApprovalDecision(False, "read_outside", name)
        return ApprovalDecision(False, sorted(kinds - {_OBSERVE})[0], name)
    return ApprovalDecision(True, "allowed")


class BenchApprover:
    """Auditor stand-in applying :func:`decide` and recording every decision."""

    def __init__(self, readable: Sequence[AddressRange], metrics: MetricsRecorder) -> None:
        """Approve reads inside ``readable`` and record ``bench.approval`` events."""
        self._readable = tuple(readable)
        self._metrics = metrics
        self.decisions: list[ApprovalDecision] = []

    async def __call__(self, request: ApprovalRequest) -> ApprovalResponse:
        """Answer one approval request immediately."""
        payload = json.loads(request.payload_json)
        decision = decide(payload, self._readable)
        self.decisions.append(decision)
        self._metrics.record(
            "bench.approval",
            approved=decision.approved,
            reason=decision.reason,
            tool=decision.tool,
            steps=len(payload["plan"]["steps"]),
        )
        return request.respond(approved=decision.approved)


@dataclass
class Transcript:
    """What one run produced, given to steps and oracles; never written to metrics.

    ``answers`` and ``tool_calls`` have one entry per attempted auditor prompt:
    its streamed text and the names of the tools the model proposed for it.
    ``final_answers`` holds the last completed model generation per prompt.
    A prompt that raises may have no corresponding entry in ``outcomes``.
    """

    answers: list[str] = field(default_factory=list)
    tool_calls: list[list[str]] = field(default_factory=list)
    tool_arguments: list[list[JsonObject]] = field(default_factory=list)
    tool_results: list[list[JsonObject]] = field(default_factory=list)
    outcomes: list[RunOutcome] = field(default_factory=list)
    sessions: list[str] = field(default_factory=list)
    decisions: list[ApprovalDecision] = field(default_factory=list)
    final_answers: list[str] = field(default_factory=list)


type Step = str | Callable[[AgentController, Transcript], Awaitable[None]]
type Oracle = Callable[[RpcRequester, Transcript], Awaitable[bool]]
type Setup = Callable[[RpcRequester, AuditContextManager], Awaitable[None]]


@dataclass(frozen=True)
class Scenario:
    """One benchmark task: auditor requests, target setup and success oracle.

    ``steps`` are auditor prompts, or actions on the controller such as a
    resume. ``oracle`` decides success from direct server reads, never from
    the model alone. ``setup`` runs after the campaign setup commands, before
    the board is prepared, when the previous run belonged to another scenario.
    ``readable`` adds ranges to the campaign's approved memory reads.
    ``project_sources`` offers the source tools of a project loaded by
    ``setup`` to the model, as ``--openai-allow-project-sources`` does.
    """

    scenario_id: str
    steps: tuple[Step, ...]
    oracle: Oracle
    setup: Setup | None = None
    readable: tuple[AddressRange, ...] = ()
    context_limit_chars: int = AgentSettings.context_limit_chars
    recollection_chars: int = AgentSettings.recollection_chars
    project_sources: bool = False

    def __post_init__(self) -> None:
        """Require a short identifier and at least one step."""
        if not _IDENTIFIER.fullmatch(self.scenario_id):
            raise ValueError(f"invalid scenario identifier: {self.scenario_id!r}")
        if not self.steps:
            raise ValueError(f"scenario {self.scenario_id} has no step")


@dataclass(frozen=True)
class RunResult:
    """Identification and outcome of one run, as recorded in ``bench.run``."""

    scenario: str
    condition: str
    run: int
    discarded: bool
    success: bool
    error: str | None
    transcript: Transcript


def schedule(
    scenarios: Sequence[str], conditions: Sequence[str], repetitions: int, seed: int
) -> list[tuple[str, str, int]]:
    """Return every ``(scenario, condition, run)`` once, shuffled by ``seed``."""
    runs = [
        (scenario, condition, run)
        for scenario in scenarios
        for condition in conditions
        for run in range(repetitions)
    ]
    random.Random(seed).shuffle(runs)
    return runs


class _SharedProvider:
    """Expose a campaign-wide provider to one controller without letting it close it."""

    def __init__(self, provider: LlmProvider) -> None:
        self._provider = provider

    @property
    def provider_id(self) -> str:
        return self._provider.provider_id

    async def status(self) -> ProviderStatus:
        return await self._provider.status()

    async def open_session(
        self,
        session_id: str,
        context: TargetContext,
        tools: tuple[ToolDefinition, ...],
        audit: JsonObject | None = None,
    ) -> LlmSession:
        return await self._provider.open_session(session_id, context, tools, audit)


class Bench:
    """Run scenarios against one server, provider and metrics file."""

    def __init__(
        self,
        client: RpcRequester,
        provider: LlmProvider,
        metrics: MetricsRecorder,
        *,
        set_prefix: Callable[[str], None],
        knowledge: KnowledgeClient | None = None,
        skills_directory: Path | None = None,
        readable: Sequence[AddressRange] = (),
        setup: Sequence[str] = DEFAULT_SETUP,
        prepare: Sequence[str] = DEFAULT_PREPARE,
        budget: AgentBudget | None = None,
        nonces: Callable[[], str] = lambda: uuid4().hex,
        progress: Callable[[str], None] = lambda line: None,
        transcript_results: bool = False,
    ) -> None:
        """Bind the campaign resources.

        Parameters
        ----------
        client : RpcRequester
            Connected server client, shared by the agent and the oracles.
        provider : LlmProvider
            Campaign-wide provider; the harness never closes it.
        metrics : MetricsRecorder
            Destination of the agent and ``bench.*`` records.
        set_prefix : Callable[[str], None]
            Sets the text that starts the system message of the next sessions.
        knowledge : KnowledgeClient or None
            Enables knowledge tools, as ``--knowledge-url`` does.
        skills_directory : Path or None
            Enables skills from this local directory for any provider.
        readable : Sequence[AddressRange]
            Ranges whose memory reads every scenario may perform.
        setup : Sequence[str]
            Server commands run when the scenario changes, before its setup.
        prepare : Sequence[str]
            Server commands run before every run, such as a reset and halt.
        budget : AgentBudget or None
            Agent limits; the dashboard defaults when None.
        nonces : Callable[[], str]
            Source of fixed-length unique run identifiers.
        progress : Callable[[str], None]
            Receives one line per finished run.
        transcript_results : bool
            Include local, unmasked tool result content in transcripts.
        """
        self._client = client
        self._provider = _SharedProvider(provider)
        self._metrics = metrics
        self._set_prefix = set_prefix
        self._knowledge = knowledge
        self._skills_directory = skills_directory
        self._readable = tuple(readable)
        self._setup = tuple(setup)
        self._prepare = tuple(prepare)
        self._budget = budget or AgentBudget()
        self._nonces = nonces
        self._progress = progress
        self._transcript_results = transcript_results
        self._audit = AuditContextManager()
        self._configured: str | None = None

    async def campaign(
        self,
        scenarios: Sequence[Scenario],
        *,
        repetitions: int,
        seed: int,
        conditions: Sequence[str] = CONDITIONS,
        warmup: bool = True,
        on_result: Callable[[int, RunResult], None] | None = None,
    ) -> list[RunResult]:
        """Run every scenario ``repetitions`` times per condition, in shuffled order.

        ``on_result``, when provided, receives each completed run and its
        zero-based position before the next run starts, including discarded runs.

        Raises
        ------
        ValueError
            When scenarios, conditions or repetitions are invalid, or when a
            scenario enables project sources with a provider other than openai.
        BenchError
            When the target cannot be set up or prepared.
        """
        by_id = {scenario.scenario_id: scenario for scenario in scenarios}
        if not by_id or len(by_id) != len(scenarios):
            raise ValueError("scenario identifiers must be present and unique")
        if not conditions or any(condition not in CONDITIONS for condition in conditions):
            raise ValueError(f"conditions must be among {', '.join(CONDITIONS)}")
        if isinstance(repetitions, bool) or repetitions < 1:
            raise ValueError("repetitions must be a positive integer")
        sourced = [scenario.scenario_id for scenario in scenarios if scenario.project_sources]
        if sourced and self._provider.provider_id != "openai":
            raise ValueError(f"project sources of {', '.join(sourced)} require the openai provider")
        order = schedule(list(by_id), conditions, repetitions, seed)
        self._metrics.record(
            "bench.campaign",
            seed=seed,
            repetitions=repetitions,
            scenarios=len(by_id),
            conditions=",".join(conditions),
            runs=len(order),
            warmup=warmup,
        )
        results: list[RunResult] = []

        def append(result: RunResult) -> None:
            if on_result is not None:
                on_result(len(results), result)
            results.append(result)

        if warmup:
            first, _, _ = order[0]
            append(await self.run(by_id[first], "cold", -1, self._nonces(), True))
        for position, (scenario_id, condition, index) in enumerate(order, 1):
            scenario = by_id[scenario_id]
            nonce = self._nonces()
            if condition == "warm":
                append(await self.run(scenario, condition, index, nonce, True))
            result = await self.run(scenario, condition, index, nonce, False)
            append(result)
            status = "ok" if result.success else f"failed ({result.error or 'oracle'})"
            self._progress(
                f"[{position}/{len(order)}] {scenario_id} {condition} #{index}: {status}"
            )
        return results

    async def run(
        self, scenario: Scenario, condition: str, index: int, nonce: str, discarded: bool
    ) -> RunResult:
        """Prepare the target and run one scenario, closing it with ``bench.run``.

        Raises
        ------
        BenchError
            When the target cannot be set up or prepared.
        """
        await self._configure(scenario)
        await self._commands(self._prepare, "prepare")
        self._set_prefix(NONCE_FORMAT.format(nonce))
        transcript = Transcript()
        approver = BenchApprover(self._readable + scenario.readable, self._metrics)
        transcript.decisions = approver.decisions
        texts: list[str] = []
        generation_text: list[str] = []
        last_generation: str | None = None
        tools: list[str] = []
        arguments: list[JsonObject] = []
        results: list[JsonObject] = []

        def sink(event: AgentEvent) -> None:
            nonlocal last_generation
            if isinstance(event, AgentText):
                texts.append(event.text)
                generation_text.append(event.text)
            elif isinstance(event, AgentGeneration):
                last_generation = "".join(generation_text)
                generation_text.clear()
            elif isinstance(event, AgentPlan):
                tools.extend(step.call.name for step in event.plan.steps)
                arguments.extend(
                    {
                        "call_id": step.call.call_id,
                        "name": step.call.name,
                        "arguments": dict(step.call.arguments),
                    }
                    for step in event.plan.steps
                )
            elif isinstance(event, AgentToolResults):
                for result in event.results:
                    item: JsonObject = {"call_id": result.call_id, "is_error": result.is_error}
                    if (
                        any(
                            call["call_id"] == result.call_id and call["name"] == "knowledge_search"
                            for call in arguments
                        )
                        and not result.is_error
                    ):
                        try:
                            document = json.loads(result.content)
                        except json.JSONDecodeError:
                            document = None
                        observation = document.get("result") if isinstance(document, dict) else None
                        matches = (
                            observation.get("results") if isinstance(observation, dict) else None
                        )
                        item["knowledge_result_count"] = (
                            len(matches) if isinstance(matches, list) else None
                        )
                    if self._transcript_results:
                        item["content"] = result.content
                    results.append(item)

        def opened(session: OpenedSession) -> None:
            transcript.sessions.append(session.session_id)

        settings = AgentSettings(
            self._provider,
            budget=self._budget,
            context_limit_chars=scenario.context_limit_chars,
            recollection_chars=scenario.recollection_chars,
            openai_allow_project_sources=scenario.project_sources,
            knowledge=self._knowledge,
            skills_directory=self._skills_directory,
            metrics=self._metrics,
        )
        controller = AgentController(
            settings, self._client, approver=approver, sink=sink, audit=self._audit
        )
        error: str | None = None
        success = False
        with self._metrics.span(
            "bench.run",
            scenario=scenario.scenario_id,
            condition=condition,
            run=index,
            discarded=discarded,
            success=False,
        ) as span:
            try:
                for step in scenario.steps:
                    if isinstance(step, str):
                        texts.clear()
                        generation_text.clear()
                        last_generation = None
                        tools.clear()
                        arguments.clear()
                        results.clear()
                        try:
                            outcome = await controller.submit(step, on_session=opened)
                        finally:
                            transcript.answers.append("".join(texts))
                            transcript.final_answers.append(
                                last_generation if last_generation is not None else "".join(texts)
                            )
                            transcript.tool_calls.append(list(tools))
                            transcript.tool_arguments.append(list(arguments))
                            transcript.tool_results.append(list(results))
                        transcript.outcomes.append(outcome)
                    else:
                        await step(controller, transcript)
                completed = all(outcome.reason == "completed" for outcome in transcript.outcomes)
                success = completed and await scenario.oracle(self._client, transcript)
                if not completed:
                    error = "incomplete"
            except _RUN_ERRORS as failure:
                error = type(failure).__name__
            finally:
                await controller.close()
            span.set(
                success=success,
                error=error,
                requests=len(transcript.outcomes),
                approvals=sum(decision.approved for decision in transcript.decisions),
                denials=sum(not decision.approved for decision in transcript.decisions),
            )
        return RunResult(
            scenario.scenario_id, condition, index, discarded, success, error, transcript
        )

    async def _configure(self, scenario: Scenario) -> None:
        if self._configured == scenario.scenario_id:
            return
        self._configured = None
        self._audit.clear_project()
        await self._commands(self._setup, "setup")
        if scenario.setup is not None:
            try:
                await scenario.setup(self._client, self._audit)
            except _RUN_ERRORS as error:
                raise BenchError(f"setup of {scenario.scenario_id} failed: {error}") from error
        self._configured = scenario.scenario_id

    async def _commands(self, commands: Sequence[str], purpose: str) -> None:
        for command in commands:
            try:
                response = await self._client.request(
                    "command.execute", {"command": command}, timeout=120
                )
            except _RUN_ERRORS as error:
                raise BenchError(f"{purpose} command {command!r} failed: {error}") from error
            if not isinstance(response, dict) or response.get("class") == "error":
                record = response.get("record") if isinstance(response, dict) else None
                raise BenchError(f"{purpose} command {command!r} failed: {record or response}")


def load_scenarios(paths: Sequence[Path]) -> list[Scenario]:
    """Import the ``SCENARIOS`` sequence of each scenario file, in order.

    Raises
    ------
    BenchError
        When a file cannot be imported or does not define scenarios.
    """
    scenarios: list[Scenario] = []
    for index, path in enumerate(paths):
        spec = importlib.util.spec_from_file_location(f"bench_scenarios_{index}", path)
        if spec is None or spec.loader is None:
            raise BenchError(f"cannot import scenarios from {path}")
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except (OSError, ImportError, SyntaxError) as error:
            raise BenchError(f"cannot import scenarios from {path}: {error}") from error
        defined = getattr(module, "SCENARIOS", None)
        if not isinstance(defined, (list, tuple)) or not all(
            isinstance(scenario, Scenario) for scenario in defined
        ):
            raise BenchError(f"{path} must define SCENARIOS as a sequence of Scenario")
        scenarios.extend(defined)
    return scenarios


def write_transcripts(
    directory: Path, results: Sequence[RunResult], *, start_index: int = 0
) -> None:
    """Write run transcripts without overwriting existing files.

    Files are created with owner-only permissions; ``start_index`` preserves
    campaign ordering when runs are saved incrementally.
    """
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for number, result in enumerate(results, start_index):
        name = f"{number:04d}-{result.scenario}-{result.condition}-{result.run}.json"
        document: dict[str, Any] = {
            "scenario": result.scenario,
            "condition": result.condition,
            "run": result.run,
            "discarded": result.discarded,
            "success": result.success,
            "error": result.error,
            "sessions": result.transcript.sessions,
            "answers": result.transcript.answers,
            "final_answers": result.transcript.final_answers,
            "tool_calls": result.transcript.tool_calls,
            "tool_arguments": result.transcript.tool_arguments,
            "tool_results": result.transcript.tool_results,
            "outcomes": [outcome.reason for outcome in result.transcript.outcomes],
            "decisions": [
                {"approved": d.approved, "reason": d.reason, "tool": d.tool}
                for d in result.transcript.decisions
            ],
        }
        path = directory / name
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(document, stream, indent=2)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("url", help="pyGdbServer JSON-RPC WebSocket URL")
    parser.add_argument("--openai-url", required=True, help="OpenAI-compatible base URL")
    parser.add_argument("--openai-model", required=True, help="Model served by the endpoint")
    parser.add_argument("--openai-timeout", type=float, default=600.0, metavar="SECONDS")
    parser.add_argument(
        "--turn-timeout",
        type=float,
        default=AgentBudget().turn_timeout,
        metavar="SECONDS",
        help="Maximum duration of each streamed model turn",
    )
    parser.add_argument("--openai-key-env", metavar="NAME", help="Variable holding the API key")
    parser.add_argument("--knowledge-url", help="pyGdbKnowledge API base URL")
    parser.add_argument("--knowledge-rd-token", type=Path, metavar="FILE")
    parser.add_argument(
        "--skills-dir", type=Path, metavar="DIR", help="Enable skills from this local directory"
    )
    parser.add_argument(
        "--scenarios",
        type=Path,
        action="append",
        required=True,
        metavar="FILE",
        help="Python file defining SCENARIOS (repeatable)",
    )
    parser.add_argument(
        "--only", action="append", default=[], metavar="ID", help="Run only these scenarios"
    )
    parser.add_argument("--metrics", type=Path, required=True, metavar="FILE")
    parser.add_argument("--transcripts", type=Path, metavar="DIR")
    parser.add_argument(
        "--transcript-results",
        action="store_true",
        help="Include unmasked tool result content in local transcripts (requires --transcripts)",
    )
    parser.add_argument("--repetitions", type=int, default=10)
    parser.add_argument("--seed", type=int, help="Shuffle seed (default: random, recorded)")
    parser.add_argument("--conditions", default="cold,warm", help="Comma-separated conditions")
    parser.add_argument("--no-warmup", action="store_true")
    parser.add_argument(
        "--readable",
        type=AddressRange.parse,
        action="append",
        default=[],
        metavar="START:SIZE",
        help="Approve memory reads inside this range (repeatable)",
    )
    parser.add_argument(
        "--setup",
        action="append",
        metavar="COMMAND",
        help=f"Command run when the scenario changes (default: {'; '.join(DEFAULT_SETUP)})",
    )
    parser.add_argument(
        "--prepare",
        action="append",
        metavar="COMMAND",
        help=f"Command run before every run (default: {'; '.join(DEFAULT_PREPARE)})",
    )
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--sampling-seed", type=int, default=0)
    return parser


async def _campaign(arguments: argparse.Namespace, scenarios: list[Scenario]) -> int:
    budget = AgentBudget(turn_timeout=arguments.turn_timeout)
    key = None
    if arguments.openai_key_env is not None:
        key = os.environ.get(arguments.openai_key_env, "").strip() or None
        if key is None:
            raise BenchError(f"environment variable {arguments.openai_key_env} is not set")
    provider = OpenAiProvider(
        OpenAiConfig(
            arguments.openai_url,
            arguments.openai_model,
            api_key=key,
            request_timeout=arguments.openai_timeout,
            temperature=arguments.temperature,
            seed=arguments.sampling_seed,
        )
    )
    knowledge = None
    if arguments.knowledge_url is not None:
        token = None
        if arguments.knowledge_rd_token is not None:
            token = read_knowledge_token(arguments.knowledge_rd_token)
        knowledge = KnowledgeClient(arguments.knowledge_url, token)
    seed = arguments.seed if arguments.seed is not None else random.SystemRandom().getrandbits(32)
    client = JsonRpcClient(arguments.url)
    metrics = JsonlMetricsRecorder.open(arguments.metrics.expanduser())
    results: list[RunResult] = []
    try:
        status = await provider.status()
        if not status.available:
            raise BenchError(f"provider is not available: {status.message}")
        await client.connect()

        def set_prefix(prefix: str) -> None:
            provider.instructions_prefix = prefix

        bench = Bench(
            client,
            provider,
            metrics,
            set_prefix=set_prefix,
            knowledge=knowledge,
            skills_directory=arguments.skills_dir,
            readable=arguments.readable,
            budget=budget,
            setup=DEFAULT_SETUP if arguments.setup is None else arguments.setup,
            prepare=DEFAULT_PREPARE if arguments.prepare is None else arguments.prepare,
            progress=print,
            transcript_results=arguments.transcript_results,
        )
        metrics.record(
            "bench.config",
            model=arguments.openai_model,
            temperature=arguments.temperature,
            sampling_seed=arguments.sampling_seed,
            nonce_chars=len(NONCE_FORMAT.format(uuid4().hex)),
            skills_enabled=arguments.skills_dir is not None,
            turn_timeout=budget.turn_timeout,
        )
        print(f"seed {seed}")
        started = time.monotonic()
        transcripts = None if arguments.transcripts is None else arguments.transcripts.expanduser()

        def save_result(number: int, result: RunResult) -> None:
            if transcripts is not None:
                write_transcripts(transcripts, (result,), start_index=number)

        results = await bench.campaign(
            scenarios,
            repetitions=arguments.repetitions,
            seed=seed,
            conditions=[c.strip() for c in arguments.conditions.split(",") if c.strip()],
            warmup=not arguments.no_warmup,
            on_result=save_result if transcripts is not None else None,
        )
        print(f"campaign finished in {time.monotonic() - started:.0f} s")
    finally:
        await client.close()
        await provider.close()
        metrics.close()
    measured = [result for result in results if not result.discarded]
    return 0 if all(result.success for result in measured) else 3


def main(argv: Sequence[str] | None = None) -> int:
    """Run a campaign from the command line and return the exit status.

    Returns ``0`` when every measured run succeeded, ``3`` when some failed
    and ``1`` when the campaign could not run.
    """
    parser = _parser()
    arguments = parser.parse_args(argv)
    if arguments.repetitions < 1:
        parser.error("--repetitions must be positive")
    if arguments.transcript_results and arguments.transcripts is None:
        parser.error("--transcript-results requires --transcripts")
    try:
        scenarios = load_scenarios(arguments.scenarios)
        if arguments.only:
            unknown = set(arguments.only) - {s.scenario_id for s in scenarios}
            if unknown:
                parser.error(f"unknown scenarios: {', '.join(sorted(unknown))}")
            scenarios = [s for s in scenarios if s.scenario_id in arguments.only]
        return asyncio.run(_campaign(arguments, scenarios))
    except (BenchError, KnowledgeError, MetricsError, OSError, ValueError) as error:
        print(f"harness: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    # Run the importable module, so that scenario files share its classes.
    from harness import main as _main

    sys.exit(_main())
