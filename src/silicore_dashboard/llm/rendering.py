# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Literal console rendering of agent events, independent of the dashboard toolkit."""

import json
from textwrap import shorten

from rich.text import Text

from ..audit import AuditContext, AuditObservation
from .contracts import ContextFact, JsonObject, JsonValue, TargetContext, ToolDefinition
from .controller import ContextUsage, ModelListing, OpenedSession, TokenUsage
from .orchestrator import (
    AgentEvent,
    AgentGeneration,
    AgentNotice,
    AgentPlan,
    AgentRunFinished,
    AgentText,
    AgentToolResults,
)
from .provider import AuthenticationState, ProviderError, ProviderStatus, ProviderUsage
from .store import StoredSession

MAX_RESULT_DISPLAY_CHARS = 2000
MAX_DISPLAYED_REGIONS = 16
MAX_BUFFERED_TEXT_CHARS = 4000
MAX_TOOL_DESCRIPTION_CHARS = 120

_TEXT_STYLE = "green"
_ERROR_STYLE = "bold red"
_INFO_STYLE = "bold cyan"


def printable(text: str) -> str:
    """Replace control and format characters, so model output cannot drive the terminal."""
    return "".join(
        character if character == "\t" or character.isprintable() else "\ufffd"
        for character in text
    )


def _lines(text: str, style: str, indent: str = "") -> list[Text]:
    return [Text(f"{indent}{printable(line)}", style=style) for line in text.split("\n")]


def _fact(fact: ContextFact) -> str:
    if fact.value is not None:
        return f"{fact.value} ({fact.source})"
    return f"unavailable: {fact.unavailable_reason} ({fact.source})"


def describe_context(session_id: str, context: TargetContext) -> list[Text]:
    """Show the auditor exactly which target facts were transmitted to the provider."""
    memory_map = context.memory_map
    entries = [
        f"  MCU: {_fact(context.mcu)}",
        f"  Revision: {_fact(context.revision)}",
        f"  Architecture: {_fact(context.architecture)}",
        f"  Debug transport: {_fact(context.debug_transport)}",
        f"  OCD: {_fact(context.ocd)}",
        f"  Core: {_fact(context.core)}",
        f"  Core model: {_fact(context.core_model)}",
        f"  CPUID: {_fact(context.cpuid)}",
        f"  SVD: {_fact(context.svd_file)}",
    ]
    if memory_map.unavailable_reason is not None:
        entries.append(
            f"  Memory map: unavailable: {memory_map.unavailable_reason} ({memory_map.source})"
        )
    else:
        entries.append(f"  Memory map: {len(memory_map.regions)} region(s) ({memory_map.source})")
        for region in memory_map.regions[:MAX_DISPLAYED_REGIONS]:
            name = f" {region.name}" if region.name else ""
            entries.append(
                f"    0x{region.start:08X}-0x{region.end - 1:08X} {region.kind}"
                f" {region.protection}{name}"
            )
        hidden = len(memory_map.regions) - MAX_DISPLAYED_REGIONS
        if hidden > 0:
            entries.append(f"    … {hidden} more region(s)")
    heading = f"Agent session {session_id} · context {context.context_id}"
    return [
        Text(printable(heading), style=_INFO_STYLE),
        *(Text(printable(entry)) for entry in entries),
    ]


def _observation(name: str, observation: AuditObservation, summary: str) -> str:
    if observation.data is None:
        return f"  {name}: unavailable: {observation.unavailable_reason} ({observation.source})"
    return f"  {name}: {summary} ({observation.source})"


def _field(data: JsonObject | None, *keys: str) -> JsonValue:
    value: JsonValue = data
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def _count(value: JsonValue) -> int:
    return len(value) if isinstance(value, list) else 0


def describe_audit(audit: AuditContext) -> list[Text]:
    """Summarize an audit context: the project, its software identity and the session state."""
    entries = []
    project = audit.project
    if project is None:
        entries.append("  Project: none loaded (use the project command)")
    else:
        description = project.description
        identity = " ".join(
            part for part in (description.name, description.version) if part is not None
        )
        entries.append(
            f"  Project: {project.rtos} {identity or '(unnamed)'} · {project.local_root}"
        )
        entries.append(f"    Server path: {project.server_path}")
        for component in description.components:
            origin = " ".join(part for part in (component.scm, component.revision) if part)
            sources = component.sources or "sources unavailable locally"
            executables = "".join(f" · {path}" for path in component.executables)
            entries.append(
                f"    {component.name} ({component.kind}) {origin or 'no scm'}"
                f" · {sources}{executables}"
            )
        entries.append(f"    Artifacts: {len(project.artifacts)} file(s) with SHA-256 digests")
    rtos = audit.rtos.data
    tasks = _count(_field(rtos, "task_list", "slots"))
    entries.append(
        _observation(
            "RTOS",
            audit.rtos,
            f"{_field(rtos, 'selected_rtos') or 'none selected'}"
            f"{' loaded' if _field(rtos, 'loaded') is True else ''} · {tasks} task slot(s)",
        )
    )
    execution = audit.execution.data
    entries.append(
        _observation(
            "Execution",
            audit.execution,
            f"{_field(execution, 'state')} · core {_field(execution, 'core')}",
        )
    )
    entries.append(
        _observation("Cores", audit.cores, f"{_count(_field(audit.cores.data, 'cores'))} core(s)")
    )
    svd = audit.svd.data
    entries.append(
        _observation(
            "SVD",
            audit.svd,
            f"{_field(svd, 'device')} · {_field(svd, 'peripheral_count')} peripheral(s)",
        )
    )
    server = audit.server.data
    entries.append(
        _observation(
            "Server",
            audit.server,
            f"OCD {_field(server, 'ocd', 'executable')} · GDB {_field(server, 'gdb', 'interpreter')}",
        )
    )
    return [
        Text(printable(f"Audit context captured {audit.captured_at}"), style=_INFO_STYLE),
        *(Text(printable(entry)) for entry in entries),
    ]


def describe_session(session: OpenedSession) -> list[Text]:
    """Describe a newly opened conversation, its disclosure and its continuity."""
    lines = describe_context(session.session_id, session.context)
    if session.audit is not None:
        lines.extend(describe_audit(session.audit))
    if session.test_data:
        lines.append(Text("  Test data analysis: automatic masking disabled", style="yellow"))
    if session.redactions:
        lines.append(
            Text(
                f"  Redacted before disclosure: {session.redactions} value(s)",
                style="yellow",
            )
        )
    if session.continues is not None:
        detail = (
            f"{session.recollection_chars} characters of recollection"
            if session.recollection_chars
            else "no recorded history to recollect"
        )
        lines.append(Text(printable(f"  Continues {session.continues}: {detail}"), style="yellow"))
    return lines


def describe_tools(tools: tuple[ToolDefinition, ...]) -> list[Text]:
    """List the current session's advertised tools with short, literal descriptions."""
    if not tools:
        return [Text("No agent session is open; tools will be listed after one is opened.")]
    lines = [Text(f"LLM tools exposed to the current session ({len(tools)})", style=_INFO_STYLE)]
    lines.extend(
        Text(
            f"  {printable(tool.name)}: "
            f"{shorten(printable(tool.description), MAX_TOOL_DESCRIPTION_CHARS, placeholder='...')}"
        )
        for tool in tools
    )
    return lines


def describe_usage(usage: ContextUsage | None) -> Text:
    """Summarize the open conversation's size against its continuation threshold."""
    if usage is None:
        return Text("Agent session: none open")
    percent = min(100, usage.used * 100 // usage.limit)
    return Text(f"Agent session context: {usage.used} / {usage.limit} characters ({percent}%)")


def _rate(label: str, value: float | None) -> str:
    return f"{label} {value:.0f} tok/s" if value is not None else f"{label} --"


def _last_generation(generation: AgentGeneration) -> list[str]:
    ttft = "--" if generation.ttft_s is None else f"{generation.ttft_s:.2f} s"
    timing = f"TTFT {ttft} · total {generation.duration_s:.2f} s"
    if not generation.usage_available:
        return ["Last request: tokens not reported by the provider", timing]
    cached = "" if generation.cached_tokens is None else f" ({generation.cached_tokens} cached)"
    return [
        f"Last request: {generation.prompt_tokens} prompt{cached} · "
        f"{generation.completion_tokens} completion tokens",
        timing,
        f"{_rate('Prefill', generation.prefill_tps)} · {_rate('decode', generation.decode_tps)}",
    ]


def describe_tokens(tokens: TokenUsage | None) -> Text:
    """Summarize provider-reported tokens and timing of the open conversation."""
    if tokens is None:
        return Text("Agent session: none open")
    if tokens.last is None:
        return Text("Agent session tokens: no request yet")
    lines = _last_generation(tokens.last)
    session = (
        f"Session: {tokens.prompt_tokens} prompt · {tokens.completion_tokens} completion "
        f"tokens in {tokens.requests} request(s)"
    )
    if tokens.reported < tokens.requests:
        session += f" ({tokens.reported} reported)"
    lines.append(session)
    return Text("\n".join(lines))


def describe_sessions(sessions: tuple[StoredSession, ...]) -> list[Text]:
    """List journaled conversations that ``/resume`` can continue."""
    if not sessions:
        return [Text("No journaled agent session")]
    lines = [Text("Journaled agent sessions (oldest first)", style=_INFO_STYLE)]
    for session in sessions:
        title = f" · {session.title}" if session.title else ""
        lines.append(
            Text(
                printable(
                    f"  {session.session_id}  {session.created_at}  "
                    f"{session.provider_id}{title}"
                )
            )
        )
    return lines


def describe_status(provider_id: str, status: ProviderStatus) -> list[Text]:
    """Render provider readiness and authentication guidance without credentials."""
    ready = status.available and status.authentication in {
        AuthenticationState.AUTHENTICATED,
        AuthenticationState.NOT_REQUIRED,
    }
    heading = Text(
        f"Agent provider {printable(provider_id)}: "
        f"{'ready' if ready else 'not ready'} · authentication {status.authentication.value}",
        style=_INFO_STYLE if ready else _ERROR_STYLE,
    )
    return [heading, *_lines(status.message, "" if ready else "red", "  ")]


def describe_models(provider_id: str, listing: ModelListing) -> list[Text]:
    """List the provider's served models, marking the one used for new conversations."""
    lines = [Text(f"Models served by {printable(provider_id)}", style=_INFO_STYLE)]
    if not listing.models:
        lines.append(Text("  no model reported", style="dim"))
    for model in listing.models:
        current = model == listing.current
        marker = "*" if current else " "
        lines.append(Text(f"  {marker} {printable(model)}", style="bold green" if current else ""))
    if listing.current is None:
        lines.append(Text("  Using the server's default model; select one with /use MODEL"))
    return lines


def describe_credits(provider_id: str, usage: ProviderUsage | None) -> Text:
    """Render used and remaining provider credits as percentages, limited quotas first."""
    heading = printable(provider_id)
    if usage is None:
        return Text(f"{heading}: credits not reported", style="dim")
    if not usage.quotas:
        return Text(f"{heading}: no quota reported", style="dim")
    text = Text(f"{heading}\n", style=_INFO_STYLE)
    ordered = sorted(usage.quotas, key=lambda quota: (quota.unlimited, quota.name))
    for index, quota in enumerate(ordered):
        name = printable(quota.name.replace("_", " "))
        if index:
            text.append("\n")
        if quota.unlimited:
            text.append(f"{name}: unlimited", style="green")
            continue
        remaining = quota.remaining_percentage
        style = "green" if remaining > 25 else "yellow" if remaining > 10 else _ERROR_STYLE
        filled = round(quota.used_percentage / 10)
        text.append(f"{name}\n")
        text.append(f"[{'█' * filled}{'·' * (10 - filled)}] ", style=style)
        text.append(f"remaining {remaining:.1f}%", style=style)
        text.append(
            f"\nused {quota.used_percentage:.1f}% · {quota.used}/{quota.entitlement} requests",
            style=style,
        )
        if quota.reset_date:
            text.append(f"\nresets {printable(quota.reset_date[:10])}", style="dim")
    return text


def describe_credits_error(provider_id: str, error: Exception) -> Text:
    """Render why credits could not be read, with sanitized provider errors only."""
    message = str(error) if isinstance(error, ProviderError) else type(error).__name__
    return Text(f"{printable(provider_id)}: credits unavailable\n{printable(message)}", style="red")


class AgentTranscript:
    """Convert orchestrator events to literal lines, joining streamed text deltas."""

    def __init__(self, max_result_chars: int = MAX_RESULT_DISPLAY_CHARS) -> None:
        """Bound the displayed size of each tool observation."""
        if max_result_chars < 1:
            raise ValueError("max_result_chars must be positive")
        self._max_result_chars = max_result_chars
        self._pending = ""

    def feed(self, event: AgentEvent) -> list[Text]:
        """Return the lines that became complete with this event."""
        if isinstance(event, AgentGeneration):
            return []
        if isinstance(event, AgentText):
            self._pending += event.text
            if "\n" not in self._pending and len(self._pending) < MAX_BUFFERED_TEXT_CHARS:
                return []
            complete, _, self._pending = self._pending.rpartition("\n")
            if not complete:
                complete, self._pending = self._pending, ""
            return _lines(complete, _TEXT_STYLE)
        lines = self.flush()
        if isinstance(event, AgentPlan):
            lines.extend(self._plan(event))
        elif isinstance(event, AgentToolResults):
            lines.extend(self._results(event))
        elif isinstance(event, AgentNotice):
            lines.extend(_lines(f"Agent: {event.message}", _ERROR_STYLE if event.error else ""))
        elif isinstance(event, AgentRunFinished):
            outcome = event.outcome
            lines.append(
                Text(
                    printable(
                        f"Agent request {outcome.reason}: {outcome.message} · "
                        f"{outcome.rounds} round(s) · {outcome.tool_calls} tool call(s)"
                    ),
                    style=_INFO_STYLE if outcome.reason == "completed" else _ERROR_STYLE,
                )
            )
        return lines

    def flush(self) -> list[Text]:
        """Return any buffered partial line."""
        pending, self._pending = self._pending, ""
        return _lines(pending, _TEXT_STYLE) if pending else []

    @staticmethod
    def _plan(event: AgentPlan) -> list[Text]:
        plan = event.plan
        lines = [
            Text(
                printable(
                    f"Agent plan {plan.plan_id} · {len(plan.steps)} step(s) · "
                    f"context {plan.target_context_id}"
                ),
                style=_INFO_STYLE,
            ),
            *_lines(f"Rationale: {plan.rationale}", "dim", "  "),
        ]
        for index, step in enumerate(plan.steps, start=1):
            arguments = json.dumps(step.call.arguments, ensure_ascii=True, sort_keys=True)
            effects = ", ".join(effect.value for effect in step.effects)
            lines.append(
                Text(printable(f"  {index}. {step.call.name} {arguments} [{effects}]"), "yellow")
            )
            lines.extend(_lines(step.purpose, "dim", "     "))
        return lines

    def _results(self, event: AgentToolResults) -> list[Text]:
        lines: list[Text] = []
        for result in event.results:
            content = result.content
            hidden = len(content) - self._max_result_chars
            if hidden > 0:
                content = f"{content[: self._max_result_chars]}… ({hidden} more characters)"
            marker = "error" if result.is_error else "ok"
            lines.append(
                Text(
                    printable(f"  [{marker}] {result.call_id}"),
                    style="red" if result.is_error else "cyan",
                )
            )
            lines.extend(_lines(content, "", "    "))
        return lines
