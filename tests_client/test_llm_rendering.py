# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Agent events are rendered literally, bounded, and without terminal control sequences."""

import pytest
from rich.text import Text

from silicore_dashboard.display import format_structure
from silicore_dashboard.llm.contracts import (
    ActionEffect,
    ActionPlan,
    ContextFact,
    MemoryMapContext,
    MemoryRegion,
    PlannedAction,
    TargetContext,
    ToolCall,
    ToolDefinition,
    ToolResult,
)
from silicore_dashboard.llm.controller import (
    ContextUsage,
    ModelListing,
    OpenedSession,
    TokenUsage,
)
from silicore_dashboard.llm.orchestrator import (
    AgentGeneration,
    AgentNotice,
    AgentPlan,
    AgentRunFinished,
    AgentText,
    AgentToolResults,
    RunOutcome,
    RunReason,
)
from silicore_dashboard.llm.provider import (
    AuthenticationState,
    ProviderError,
    ProviderStatus,
    ProviderUsage,
    QuotaUsage,
)
from silicore_dashboard.llm.rendering import (
    MAX_BUFFERED_TEXT_CHARS,
    MAX_DISPLAYED_REGIONS,
    MAX_TOOL_DESCRIPTION_CHARS,
    AgentTranscript,
    describe_context,
    describe_credits,
    describe_credits_error,
    describe_models,
    describe_session,
    describe_sessions,
    describe_status,
    describe_tools,
    describe_tokens,
    describe_usage,
    printable,
)
from silicore_dashboard.llm.store import StoredSession


def _plain(lines: list[Text]) -> list[str]:
    return [line.plain for line in lines]


def _context(regions: int = 1) -> TargetContext:
    return TargetContext(
        "ctx-1",
        ContextFact("STM32U585", "lscpu"),
        ContextFact(None, "lscpu", "revision register unreadable"),
        ContextFact("armv8-m.main", "gdb"),
        ContextFact("swd", "ocd"),
        ContextFact("openocd", "server"),
        ContextFact("0", "gdb"),
        MemoryMapContext(
            tuple(
                MemoryRegion(
                    0x08000000 + index * 0x1000,
                    0x08001000 + index * 0x1000,
                    "flash",
                    "gdb",
                    "bank",
                    "ro",
                )
                for index in range(regions)
            ),
            "gdb",
        ),
        ContextFact("/srv/STM32U585.svd", "svd"),
    )


def test_printable_neutralizes_escape_and_bidirectional_characters() -> None:
    assert printable("a\x1b[2Jb\u202ec\td") == "a\ufffd[2Jb\ufffdc\td"


def test_structured_display_preserves_empty_keys_lists_and_multiline_values() -> None:
    assert format_structure({"": [[], {}, [False]], "text": "first\nsecond", "empty": ""}) == (
        ":\n  -\n    (empty list)\n  -\n    (empty object)\n"
        '  -\n    - false\ntext: first\n  second\nempty: ""'
    )


def test_streamed_text_is_joined_into_complete_lines() -> None:
    transcript = AgentTranscript()
    assert transcript.feed(AgentText("Hel")) == []
    assert _plain(transcript.feed(AgentText("lo\nwor"))) == ["Hello"]
    assert _plain(transcript.feed(AgentText("ld\n\nnext"))) == ["world", ""]
    assert _plain(transcript.flush()) == ["next"]
    assert transcript.flush() == []


def test_unterminated_text_is_bounded() -> None:
    transcript = AgentTranscript()
    lines = transcript.feed(AgentText("x" * MAX_BUFFERED_TEXT_CHARS))
    assert _plain(lines) == ["x" * MAX_BUFFERED_TEXT_CHARS]
    assert transcript.flush() == []


def test_non_text_event_flushes_pending_text_first() -> None:
    transcript = AgentTranscript()
    transcript.feed(AgentText("partial"))
    lines = _plain(transcript.feed(AgentNotice("context refreshed")))
    assert lines == ["partial", "Agent: context refreshed"]


def test_plan_shows_tools_arguments_effects_and_purposes_literally() -> None:
    plan = ActionPlan(
        "plan-1",
        "ctx-1",
        "[bold]Inspect[/] GPIO",
        (
            PlannedAction(
                ToolCall("r1", "memory_read", {"length": 4, "address": 0x48000000}),
                "Read MODER\x1b]0;x\x07",
                (ActionEffect.READ_MEMORY,),
            ),
        ),
    )
    lines = _plain(AgentTranscript().feed(AgentPlan(plan)))
    assert lines == [
        "Agent plan plan-1 · 1 step(s) · context ctx-1",
        "  Rationale: [bold]Inspect[/] GPIO",
        "  1. memory_read [read_memory]",
        "     length: 4",
        "     address: 1207959552",
        "     Read MODER\ufffd]0;x\ufffd",
    ]


def test_structured_tool_results_are_literal_and_hierarchical() -> None:
    content = (
        '{"résultat":{"values":[true,null,{"name":"[bold]é\\u001b[0m"}],'
        '"empty":[],"literal":"{\\"x\\":1}"}}'
    )
    lines = _plain(AgentTranscript().feed(AgentToolResults((ToolResult("r", content),))))
    assert lines == [
        "  [ok] r",
        "    résultat:",
        "      values:",
        "        - true",
        "        - null",
        "        -",
        "          name: [bold]é\ufffd[0m",
        "      empty:",
        "        (empty list)",
        '      literal: {"x":1}',
    ]


def test_structured_result_truncates_after_formatting_and_invalid_json_stays_literal() -> None:
    transcript = AgentTranscript(max_result_chars=25)
    lines = _plain(
        transcript.feed(
            AgentToolResults(
                (ToolResult("structured", '{"result":{"name":"abcdefghijklmnopqrstuvwxyz"}}'),)
            )
        )
    )
    assert lines == [
        "  [ok] structured",
        "    result:",
        "      name: abcdefghi… (17 more characters)",
    ]
    lines = _plain(
        AgentTranscript().feed(
            AgentToolResults((ToolResult("invalid", '{"unterminated":'), ToolResult("text", "42")))
        )
    )
    assert lines == ["  [ok] invalid", '    {"unterminated":', "  [ok] text", "    42"]


def test_results_are_truncated_and_marked() -> None:
    results = (ToolResult("r1", "abcdef\nline"), ToolResult("r2", "denied", is_error=True))
    lines = AgentTranscript(max_result_chars=4).feed(AgentToolResults(results))
    assert _plain(lines) == [
        "  [ok] r1",
        "    abcd… (7 more characters)",
        "  [error] r2",
        "    deni… (2 more characters)",
    ]
    assert lines[2].style == "red"


def test_invalid_result_bound_is_rejected() -> None:
    with pytest.raises(ValueError):
        AgentTranscript(max_result_chars=0)


@pytest.mark.parametrize(
    ("reason", "style"), [("completed", "bold cyan"), ("cancelled", "bold red")]
)
def test_run_completion_summarizes_usage(reason: RunReason, style: str) -> None:
    outcome = RunOutcome(reason, "done", 2, 3, 10)
    (line,) = AgentTranscript().feed(AgentRunFinished(outcome))
    assert line.plain == f"Agent request {reason}: done · 2 round(s) · 3 tool call(s)"
    assert line.style == style


def test_error_notice_is_highlighted() -> None:
    (line,) = AgentTranscript().feed(AgentNotice("lost", error=True))
    assert line.style == "bold red"


def test_context_description_lists_every_transmitted_fact() -> None:
    lines = _plain(describe_context("session-1", _context()))
    assert lines == [
        "Agent session session-1 · context ctx-1",
        "  MCU: STM32U585 (lscpu)",
        "  Revision: unavailable: revision register unreadable (lscpu)",
        "  Architecture: armv8-m.main (gdb)",
        "  Debug transport: swd (ocd)",
        "  OCD: openocd (server)",
        "  Core: 0 (gdb)",
        "  Core model: unavailable: server did not report core model (target.context)",
        "  CPUID: unavailable: server did not report CPUID (target.context)",
        "  SVD: /srv/STM32U585.svd (svd)",
        "  Memory map: 1 region(s) (gdb)",
        "    0x08000000-0x08000FFF flash ro bank",
    ]


def test_context_description_bounds_regions_and_reports_missing_maps() -> None:
    lines = _plain(describe_context("s", _context(MAX_DISPLAYED_REGIONS + 2)))
    assert lines[-1] == "    … 2 more region(s)"
    assert len(lines) == 11 + MAX_DISPLAYED_REGIONS + 1
    fact = ContextFact("x", "y")
    missing = TargetContext(
        "ctx-2", fact, fact, fact, fact, fact, fact, MemoryMapContext((), "gdb", "no map"), fact
    )
    assert describe_context("s", missing)[-1].plain == "  Memory map: unavailable: no map (gdb)"


def test_status_reports_readiness_and_guidance() -> None:
    ready = describe_status(
        "scripted", ProviderStatus(True, AuthenticationState.NOT_REQUIRED, "Local")
    )
    assert _plain(ready) == [
        "Agent provider scripted: ready · authentication not_required",
        "  Local",
    ]
    required = describe_status(
        "github-copilot",
        ProviderStatus(True, AuthenticationState.REQUIRED, "Run 'copilot login'."),
    )
    assert required[0].plain.endswith("not ready · authentication required")
    assert required[0].style == "bold red"


def test_session_description_reports_redactions_and_continuity() -> None:
    plain = _plain(describe_session(OpenedSession("s-1", _context())))
    assert plain == _plain(describe_context("s-1", _context()))
    lines = describe_session(OpenedSession("s-2", _context(), 2, "s-\x1b1", 900))
    text = _plain(lines)
    assert text[-2:] == [
        "  Redacted before disclosure: 2 value(s)",
        "  Continues s-\ufffd1: 900 characters of recollection",
    ]
    assert lines[-1].style == "yellow"
    empty = _plain(describe_session(OpenedSession("s-3", _context(), continues="s-1")))
    assert empty[-1] == "  Continues s-1: no recorded history to recollect"
    test_data = describe_session(OpenedSession("s-4", _context(), test_data=True))
    assert test_data[-1].plain == "  Test data analysis: automatic masking disabled"
    assert test_data[-1].style == "yellow"


def test_usage_is_reported_as_a_bounded_percentage() -> None:
    assert describe_usage(None).plain == "Agent session: none open"
    assert describe_usage(ContextUsage(30, 120)).plain == (
        "Agent session context: 30 / 120 characters (25%)"
    )
    assert describe_usage(ContextUsage(500, 100)).plain.endswith("(100%)")


def test_tokens_report_the_last_request_and_the_session_totals() -> None:
    assert describe_tokens(None).plain == "Agent session: none open"
    assert describe_tokens(TokenUsage()).plain == "Agent session tokens: no request yet"
    reported = AgentGeneration(1200, 41, 1000, 0.5, 2.5, 400.0, 20.0)
    tokens = TokenUsage().add(reported).add(reported)
    assert describe_tokens(tokens).plain.splitlines() == [
        "Last request: 1200 prompt (1000 cached) · 41 completion tokens",
        "TTFT 0.50 s · total 2.50 s",
        "Prefill 400 tok/s · decode 20 tok/s",
        "Session: 2400 prompt · 82 completion tokens in 2 request(s)",
    ]
    unreported = AgentGeneration(None, None, None, None, 1.25, None, None)
    assert describe_tokens(tokens.add(unreported)).plain.splitlines() == [
        "Last request: tokens not reported by the provider",
        "TTFT -- · total 1.25 s",
        "Session: 2400 prompt · 82 completion tokens in 3 request(s) (2 reported)",
    ]
    uncached = AgentGeneration(10, 1, None, 0.1, 0.1, 100.0, None)
    assert describe_tokens(TokenUsage().add(uncached)).plain.splitlines()[::2] == [
        "Last request: 10 prompt · 1 completion tokens",
        "Prefill 100 tok/s · decode --",
    ]


def test_transcript_ignores_generation_reports_without_flushing_text() -> None:
    transcript = AgentTranscript()
    assert transcript.feed(AgentText("partial")) == []
    assert transcript.feed(AgentGeneration(1, 1, None, 0.1, 0.2, None, None)) == []
    assert _plain(transcript.flush()) == ["partial"]


def test_sessions_are_listed_with_their_titles() -> None:
    assert _plain(describe_sessions(())) == ["No journaled agent session"]
    sessions = (
        StoredSession("a", "scripted", "", "ctx-1", "2026-01-01T00:00:00Z"),
        StoredSession("b", "scripted", "continues a", "ctx-1", "2026-01-02T00:00:00Z"),
    )
    assert _plain(describe_sessions(sessions)) == [
        "Journaled agent sessions (oldest first)",
        "  a  2026-01-01T00:00:00Z  scripted",
        "  b  2026-01-02T00:00:00Z  scripted · continues a",
    ]


def test_tools_are_listed_with_bounded_literal_descriptions() -> None:
    tools = (
        ToolDefinition("read", "Read a local value.", {}),
        ToolDefinition("inspect", "Sensitive\u202e " + "detail " * 40, {}),
    )
    lines = _plain(describe_tools(tools))
    assert lines[0] == "LLM tools exposed to the current session (2)"
    assert lines[1] == "  read: Read a local value."
    assert lines[2].startswith("  inspect: Sensitive\ufffd")
    assert len(lines[2].split(": ", maxsplit=1)[1]) <= MAX_TOOL_DESCRIPTION_CHARS
    assert lines[2].endswith("...")
    assert _plain(describe_tools(())) == [
        "No agent session is open; tools will be listed after one is opened."
    ]


def test_models_are_listed_with_the_current_selection_marked() -> None:
    listing = ModelListing(("llama3.2:latest", "qwen\x1b[2J3"), "llama3.2:latest")
    assert _plain(describe_models("openai", listing)) == [
        "Models served by openai",
        "  * llama3.2:latest",
        "    qwen\ufffd[2J3",
    ]


def test_models_report_the_server_default_and_empty_catalogues() -> None:
    lines = _plain(describe_models("opencode", ModelListing((), None)))
    assert lines[0] == "Models served by opencode"
    assert lines[1] == "  no model reported"
    assert "/use MODEL" in lines[2]


def test_credits_show_limited_quotas_first_with_used_and_remaining_percentages() -> None:
    usage = ProviderUsage(
        (
            QuotaUsage("chat", 100.0, 0, None),
            QuotaUsage("premium_interactions", 37.5, 1875, 3000, "2026-11-01T00:00:00Z"),
        )
    )
    lines = describe_credits("github-copilot", usage).plain.splitlines()
    assert lines == [
        "github-copilot",
        "premium interactions",
        "[██████····] remaining 37.5%",
        "used 62.5% · 1875/3000 requests",
        "resets 2026-11-01",
        "chat: unlimited",
    ]


@pytest.mark.parametrize(("remaining", "style"), [(80.0, "green"), (20.0, "yellow"), (5.0, "red")])
def test_credit_level_is_coloured_by_remaining_share(remaining: float, style: str) -> None:
    text = describe_credits("p", ProviderUsage((QuotaUsage("q", remaining, 1, 10),)))
    assert any(style in str(span.style) for span in text.spans)


def test_missing_or_failed_credits_are_explicit_and_sanitized() -> None:
    assert describe_credits("p", None).plain == "p: credits not reported"
    assert describe_credits("p", ProviderUsage(())).plain == "p: no quota reported"
    failed = describe_credits_error("p", ProviderError("Copilot quota query failed\x1b[2J"))
    assert failed.plain == "p: credits unavailable\nCopilot quota query failed\ufffd[2J"
    assert describe_credits_error("p", RuntimeError("secret")).plain.endswith("RuntimeError")


@pytest.mark.parametrize(
    "arguments",
    [("", 1.0, 0, 1), ("q", -0.1, 0, 1), ("q", 100.1, 0, 1), ("q", 1.0, -1, 1), ("q", 1.0, 0, -1)],
)
def test_quota_values_are_validated(arguments: tuple[str, float, int, int]) -> None:
    with pytest.raises(ValueError):
        QuotaUsage(*arguments)
