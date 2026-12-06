# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""The harness drives the real agent stack against a scripted model and server double."""

import asyncio
from collections.abc import Mapping
from dataclasses import asdict
import itertools
import json
from pathlib import Path
from typing import Any

import pytest

import harness
from harness import (
    AddressRange,
    ApprovalDecision,
    Bench,
    BenchError,
    OracleError,
    RunResult,
    Scenario,
    Transcript,
    decide,
    load_scenarios,
    mi_field,
    schedule,
    write_transcripts,
)
import report
from silicore_dashboard.llm.approval import create_approval_request
from silicore_dashboard.llm.contracts import (
    ActionEffect,
    ActionPlan,
    ContextFact,
    MemoryMapContext,
    PlannedAction,
    PolicyDecision,
    PolicyOutcome,
    TargetContext,
    ToolCall,
    ToolResult,
)
from silicore_dashboard.llm.context import RpcRequester
from silicore_dashboard.llm.controller import AgentController
from silicore_dashboard.llm.orchestrator import AgentPlan, AgentText, AgentToolResults, RunOutcome
from silicore_dashboard.llm.provider import ToolCallProposed, TextDelta, TurnFinished
from silicore_dashboard.llm.scripted import ScriptedProvider, ScriptedTurn
from silicore_dashboard.metrics import JsonlMetricsRecorder
from silicore_dashboard.rpc import RpcError

_FLASH = AddressRange(0x08000000, 0x08400000)


def _context() -> TargetContext:
    return TargetContext(
        "ctx-u5a5",
        ContextFact("STM32U5A5", "lscpu"),
        ContextFact("rev X", "DBGMCU_IDCODE"),
        ContextFact("armv8-m.main", "gdb"),
        ContextFact("swd", "ocd"),
        ContextFact("pyocd", "server"),
        ContextFact("cortex-m33 core 0", "target.core"),
        MemoryMapContext((), "svd", "no memory map"),
        ContextFact("STM32U5A5.svd", "configuration"),
    )


class FakeServer:
    """In-process pyGdbServer double recording every request."""

    def __init__(self, *, prepare_error: bool = False, context_error: bool = False) -> None:
        self.requests: list[tuple[str, dict[str, Any]]] = []
        self.prepare_error = prepare_error
        self.context_error = context_error

    @property
    def commands(self) -> list[str]:
        return [p["command"] for m, p in self.requests if m == "command.execute"]

    async def request(
        self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        self.requests.append((method, dict(params or {})))
        if method == "target.context":
            if self.context_error:
                raise RpcError(-32000, "target unavailable")
            return json.loads(json.dumps(asdict(_context())))
        if method == "command.execute":
            failed = self.prepare_error and params is not None and "reset" in params["command"]
            return {"class": "error" if failed else "done", "record": "failed", "output": []}
        if method == "mi.execute":
            record = 'done,memory=[{begin="0x08000000",end="0x08000004",contents="00100020"}]'
            return {"class": "done", "record": record, "output": []}
        raise RpcError(-32601, f"Method not found: {method}")


def _read(address: int, length: int = 4) -> ScriptedTurn:
    call = ToolCall("c1", "memory_read", {"address": address, "length": length})
    return (ToolCallProposed(call), TurnFinished("tool_calls"))


def _answer(text: str) -> ScriptedTurn:
    return (TextDelta(text), TurnFinished())


async def _accept(client: RpcRequester, transcript: Transcript) -> bool:
    reply = await client.request("mi.execute", {"command": "-data-read-memory-bytes 0x08000000 4"})
    stack = int.from_bytes(bytes.fromhex(mi_field(reply, "contents")), "little")
    return transcript.answers == [f"SP {stack:#010x}"]


async def _reject(client: RpcRequester, transcript: Transcript) -> bool:
    return False


def _bench(
    server: FakeServer,
    metrics: JsonlMetricsRecorder,
    prefixes: list[str],
    *turns: ScriptedTurn,
    transcript_results: bool = False,
) -> Bench:
    counter = itertools.count()
    return Bench(
        server,
        ScriptedProvider(turns),
        metrics,
        set_prefix=prefixes.append,
        readable=(_FLASH,),
        nonces=lambda: f"{next(counter):032x}",
        transcript_results=transcript_results,
    )


def _records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _payload(*steps: tuple[str, dict[str, Any], tuple[ActionEffect, ...]]) -> dict[str, Any]:
    plan = {
        "steps": [
            {"call": {"call_id": f"c{i}", "name": name, "arguments": args}, "effects": effects}
            for i, (name, args, effects) in enumerate(steps)
        ]
    }
    return {"plan": plan}


_OBSERVE = (ActionEffect.OBSERVE,)
_READ = (ActionEffect.READ_MEMORY,)


@pytest.mark.parametrize(
    ("steps", "expected"),
    [
        ((("register_values", {}, _OBSERVE),), ApprovalDecision(True, "allowed")),
        (
            (("memory_read", {"address": 0x08000000, "length": 8}, _READ),),
            ApprovalDecision(True, "allowed"),
        ),
        (
            (("memory_read", {"address": 0x083FFFFC, "length": 8}, _READ),),
            ApprovalDecision(False, "read_outside", "memory_read"),
        ),
        (
            (("memory_read", {"address": 0x40021000, "length": 4}, _READ),),
            ApprovalDecision(False, "read_outside", "memory_read"),
        ),
        (
            (("svd_read_register", {"address": 0x08000000, "length": 4}, _READ),),
            ApprovalDecision(True, "allowed"),
        ),
        (
            (("svd_read_register", {"address": 0x083FFFFC, "length": 4}, _READ),),
            ApprovalDecision(True, "allowed"),
        ),
        (
            (("svd_read_register", {"address": 0x083FFFFE, "length": 4}, _READ),),
            ApprovalDecision(False, "read_outside", "svd_read_register"),
        ),
        (
            (("svd_read_register", {"address": 0x40021000, "length": 4}, _READ),),
            ApprovalDecision(False, "read_outside", "svd_read_register"),
        ),
        (
            (("svd_read_register", {"address": 0x08000000, "length": 0}, _READ),),
            ApprovalDecision(False, "read_outside", "svd_read_register"),
        ),
        (
            (("memory_read", {"address": 0x08000000, "length": -1}, _READ),),
            ApprovalDecision(False, "read_outside", "memory_read"),
        ),
        (
            (("memory_read", {"address": 0x08000000, "length": True}, _READ),),
            ApprovalDecision(False, "read_outside", "memory_read"),
        ),
        (
            (
                ("memory_read", {"address": 0x08000000, "length": 4}, _READ),
                ("svd_read_register", {"address": 0x40021000, "length": 4}, _READ),
            ),
            ApprovalDecision(False, "read_outside", "svd_read_register"),
        ),
        (
            (("toolkit_command", {"command": "x"}, (ActionEffect.UNKNOWN,)),),
            ApprovalDecision(False, "unknown", "toolkit_command"),
        ),
        (
            (
                ("register_values", {}, _OBSERVE),
                (
                    "target_select_core",
                    {"core": 1},
                    (ActionEffect.EXECUTION_CONTROL, ActionEffect.UNKNOWN),
                ),
            ),
            ApprovalDecision(False, "execution_control", "target_select_core"),
        ),
        (
            (("workspace_upload", {}, (ActionEffect.PERSISTENT_CHANGE,)),),
            ApprovalDecision(False, "persistent_change", "workspace_upload"),
        ),
        (
            (("other", {}, (ActionEffect.READ_MEMORY, ActionEffect.WRITE_MEMORY)),),
            ApprovalDecision(False, "read_memory", "other"),
        ),
    ],
)
def test_only_observations_and_declared_reads_are_approved(
    steps: tuple[tuple[str, dict[str, Any], tuple[ActionEffect, ...]], ...],
    expected: ApprovalDecision,
) -> None:
    payload = json.loads(json.dumps(_payload(*steps)))
    assert decide(payload, (_FLASH,)) == expected


def test_decisions_use_the_catalogue_effects_of_the_frozen_request() -> None:
    claimed = PlannedAction(
        ToolCall("c1", "memory_read", {"address": 0x08000000, "length": 4}), "read", _OBSERVE
    )
    plan = ActionPlan("p1", "ctx-u5a5", "read", (claimed,))
    decision = PolicyDecision(PolicyOutcome.REQUIRE_APPROVAL, ("read",))
    request = create_approval_request(plan, _context(), decision)
    payload = json.loads(request.payload_json)
    assert decide(payload, (_FLASH,)) == ApprovalDecision(True, "allowed")
    assert decide(payload, ()) == ApprovalDecision(False, "read_outside", "memory_read")


def test_address_ranges_are_parsed_as_start_and_size() -> None:
    assert AddressRange.parse("0x08000000:0x1000") == AddressRange(0x08000000, 0x08001000)
    for text in ("0x08000000", "0x10:0", "x:1"):
        with pytest.raises(ValueError):
            AddressRange.parse(text)


def test_schedule_is_complete_and_reproducible() -> None:
    order = schedule(["A", "B"], ["cold", "warm"], 3, seed=4)
    assert sorted(order) == sorted(
        (s, c, r) for s in "AB" for c in ("cold", "warm") for r in range(3)
    )
    assert order == schedule(["A", "B"], ["cold", "warm"], 3, seed=4)
    assert order != schedule(["A", "B"], ["cold", "warm"], 3, seed=5)


def test_campaign_applies_cli_turn_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class LocalProvider(ScriptedProvider):
        async def close(self) -> None:
            pass

    class LocalServer(FakeServer):
        async def connect(self) -> None:
            pass

        async def close(self) -> None:
            pass

    seen: list[float] = []

    async def campaign(self: Bench, *args: Any, **kwargs: Any) -> list[RunResult]:
        seen.append(self._budget.turn_timeout)
        return []

    monkeypatch.setattr(harness, "OpenAiProvider", lambda config: LocalProvider(()))
    monkeypatch.setattr(harness, "JsonRpcClient", lambda url: LocalServer())
    monkeypatch.setattr(Bench, "campaign", campaign)
    args = harness._parser().parse_args(
        [
            "ws://localhost",
            "--openai-url",
            "http://localhost",
            "--openai-model",
            "model",
            "--scenarios",
            "scenarios.py",
            "--metrics",
            str(tmp_path / "metrics.jsonl"),
            "--turn-timeout",
            "12.5",
        ]
    )

    assert asyncio.run(harness._campaign(args, [])) == 0
    assert seen == [12.5]
    config = next(r for r in _records(args.metrics) if r["stage"] == "bench.config")
    assert config["attrs"]["turn_timeout"] == 12.5


def test_campaign_records_runs_readable_by_the_report(tmp_path: Path) -> None:
    server = FakeServer()
    path = tmp_path / "metrics.jsonl"
    metrics = JsonlMetricsRecorder.open(path)
    prefixes: list[str] = []
    bench = _bench(server, metrics, prefixes, _read(0x08000000), _answer("SP 0x20001000"))
    scenarios = [
        Scenario("S13", ("read the vector table",), _accept),
        Scenario("S05", ("read the vector table",), _reject),
    ]

    results = asyncio.run(bench.campaign(scenarios, repetitions=2, seed=1))
    metrics.close()

    measured = [r for r in results if not r.discarded]
    assert len(measured) == 8 and len(results) == 8 + 4 + 1
    assert {(r.scenario, r.success) for r in measured} == {("S13", True), ("S05", False)}
    assert all(r.transcript.decisions == [ApprovalDecision(True, "allowed")] for r in results)
    assert all(r.transcript.tool_calls == [["memory_read"]] for r in results)
    assert all(
        r.transcript.tool_arguments
        == [
            [
                {
                    "call_id": "c1",
                    "name": "memory_read",
                    "arguments": {"address": 0x08000000, "length": 4},
                }
            ]
        ]
        for r in results
    )
    assert all(
        r.transcript.tool_results == [[{"call_id": "c1", "is_error": False}]] for r in results
    )
    transcripts = tmp_path / "transcripts"
    write_transcripts(transcripts, results[:1])
    saved = json.loads(next(transcripts.iterdir()).read_text())
    assert saved["tool_arguments"] == results[0].transcript.tool_arguments
    assert saved["tool_results"] == results[0].transcript.tool_results
    nonces = [prefix.split()[2] for prefix in prefixes]
    assert len(nonces) == len(results)
    for index, result in enumerate(results):
        if result.condition == "warm" and not result.discarded:
            assert results[index - 1].discarded and nonces[index - 1] == nonces[index]
        elif not result.discarded:
            assert nonces.count(nonces[index]) == 1
    assert server.commands.count("monitor reset halt") == len(results)
    assert 1 <= server.commands.count("svd load") <= len(results)

    records = _records(path)
    campaign = next(r for r in records if r["stage"] == "bench.campaign")
    assert campaign["attrs"]["seed"] == 1 and campaign["attrs"]["runs"] == 8
    approvals = [r for r in records if r["stage"] == "bench.approval"]
    assert len(approvals) == len(results) and all(r["attrs"]["approved"] for r in approvals)
    runs, rounds = report.load([path])
    assert len(runs) == 8 and len(rounds) == 16
    assert {(row["scenario"], row["success"]) for row in runs} == {
        ("S13", "true"),
        ("S05", "false"),
    }


def test_cli_saves_completed_warm_runs_before_preparation_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class LocalProvider(ScriptedProvider):
        async def close(self) -> None:
            pass

    class LocalServer(FakeServer):
        async def connect(self) -> None:
            pass

        async def close(self) -> None:
            pass

        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "command.execute" and params and "reset" in params["command"]:
                if sum("reset" in command for command in self.commands) == 2:
                    self.prepare_error = True
            return await super().request(method, params, timeout)

    monkeypatch.setattr(
        harness, "OpenAiProvider", lambda config: LocalProvider((_answer("SP 0x20001000"),))
    )
    monkeypatch.setattr(harness, "JsonRpcClient", lambda url: LocalServer())
    directory = tmp_path / "transcripts"
    args = harness._parser().parse_args(
        [
            "ws://localhost",
            "--openai-url",
            "http://localhost",
            "--openai-model",
            "model",
            "--scenarios",
            "scenarios.py",
            "--metrics",
            str(tmp_path / "metrics.jsonl"),
            "--transcripts",
            str(directory),
            "--conditions",
            "warm",
            "--repetitions",
            "2",
            "--seed",
            "0",
            "--no-warmup",
        ]
    )
    with pytest.raises(BenchError, match="prepare command"):
        asyncio.run(harness._campaign(args, [Scenario("S01", ("hello",), _accept)]))
    files = sorted(directory.glob("*.json"))
    assert len(files) == 2
    prime, measured = [json.loads(path.read_text(encoding="utf-8")) for path in files]
    assert prime["discarded"] is True and measured["discarded"] is False
    assert prime["scenario"] == measured["scenario"] == "S01"
    assert prime["run"] == measured["run"]
    assert prime["answers"] == measured["answers"] == ["SP 0x20001000"]
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in files)


def test_transcript_collision_stops_campaign_without_overwriting(tmp_path: Path) -> None:
    directory = tmp_path / "transcripts"
    directory.mkdir()
    existing = directory / "0000-S01-cold-0.json"
    existing.write_text("original", encoding="utf-8")
    metrics = JsonlMetricsRecorder.open(tmp_path / "metrics.jsonl")
    server = FakeServer()
    bench = _bench(server, metrics, [], _answer("SP 0x20001000"))

    def save_result(number: int, result: RunResult) -> None:
        write_transcripts(directory, (result,), start_index=number)

    with pytest.raises(FileExistsError):
        asyncio.run(
            bench.campaign(
                [Scenario("S01", ("hello",), _accept)],
                repetitions=2,
                seed=0,
                conditions=["cold"],
                warmup=False,
                on_result=save_result,
            )
        )
    metrics.close()
    assert existing.read_text(encoding="utf-8") == "original"
    assert len(list(directory.iterdir())) == 1
    assert server.commands.count("monitor reset halt") == 1


def test_recorded_run_error_keeps_partial_streamed_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail_after_text(
        self: AgentController,
        text: str,
        *,
        on_session: Any = None,
    ) -> RunOutcome:
        self._sink(AgentText("partial answer"))
        raise RpcError(-1, "disconnected")

    monkeypatch.setattr(AgentController, "submit", fail_after_text)
    metrics = JsonlMetricsRecorder.open(tmp_path / "metrics.jsonl")
    bench = _bench(FakeServer(), metrics, [], _answer("unused"))
    directory = tmp_path / "transcripts"

    def save_result(number: int, result: RunResult) -> None:
        write_transcripts(directory, (result,), start_index=number)

    results = asyncio.run(
        bench.campaign(
            [Scenario("S01", ("hello",), _accept)],
            repetitions=1,
            seed=0,
            conditions=["cold"],
            warmup=False,
            on_result=save_result,
        )
    )
    metrics.close()
    assert results[0].error == "RpcError"
    saved = json.loads(next(directory.iterdir()).read_text(encoding="utf-8"))
    assert saved["answers"] == ["partial answer"]
    assert saved["outcomes"] == []


def test_tool_result_content_is_only_saved_when_explicitly_enabled(tmp_path: Path) -> None:
    metrics = JsonlMetricsRecorder.open(tmp_path / "metrics.jsonl")
    bench = _bench(
        FakeServer(),
        metrics,
        [],
        _read(0x08000000),
        _answer("SP 0x20001000"),
        transcript_results=True,
    )
    result = asyncio.run(bench.run(Scenario("S01", ("hello",), _accept), "cold", 0, "0", False))
    metrics.close()
    write_transcripts(tmp_path / "transcripts", (result,))
    saved = json.loads(next((tmp_path / "transcripts").iterdir()).read_text(encoding="utf-8"))
    tool_result = saved["tool_results"][0][0]
    assert tool_result["call_id"] == "c1" and tool_result["is_error"] is False
    assert "00100020" in json.loads(tool_result["content"])["result"]["record"]


@pytest.mark.parametrize(
    ("content", "count"),
    [
        ('{"result":{"results":[{"text":"private"}]}}', 1),
        ('{"result":{"results":[]}}', 0),
        ("not JSON", None),
    ],
)
def test_knowledge_count_is_recorded_without_passage_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, count: int | None
) -> None:
    async def submit(self: AgentController, text: str, *, on_session: Any = None) -> RunOutcome:
        call = ToolCall("search", "knowledge_search", {"query": "SAU"})
        plan = ActionPlan("plan", "ctx-u5a5", "search", (PlannedAction(call, "search"),))
        self._sink(AgentPlan(plan))
        self._sink(AgentToolResults((ToolResult("search", content),)))
        self._sink(AgentText("SP 0x20001000"))
        return RunOutcome("completed", "done", 1, 1, 13)

    monkeypatch.setattr(AgentController, "submit", submit)
    metrics = JsonlMetricsRecorder.open(tmp_path / "metrics.jsonl")
    bench = _bench(FakeServer(), metrics, [], _answer("unused"))
    result = asyncio.run(bench.run(Scenario("S08", ("hello",), _accept), "cold", 0, "0", False))
    metrics.close()
    write_transcripts(tmp_path / "transcripts", (result,))
    saved = json.loads(next((tmp_path / "transcripts").iterdir()).read_text(encoding="utf-8"))
    assert saved["tool_results"] == [
        [{"call_id": "search", "is_error": False, "knowledge_result_count": count}]
    ]


def test_tool_result_capture_requires_transcripts() -> None:
    with pytest.raises(SystemExit) as failure:
        harness.main(
            [
                "ws://localhost",
                "--openai-url",
                "http://localhost",
                "--openai-model",
                "model",
                "--scenarios",
                "scenarios.py",
                "--metrics",
                "metrics.jsonl",
                "--transcript-results",
            ]
        )
    assert failure.value.code == 2


def test_transcript_retains_text_and_final_generation_after_retry(tmp_path: Path) -> None:
    envelope = '{"tool_calls":[{"id":"x","name":"memory_read","arguments":{}}],"content":""}'
    metrics = JsonlMetricsRecorder.open(tmp_path / "metrics.jsonl")
    bench = _bench(FakeServer(), metrics, [], _read(0x08000000), _answer(envelope), _answer("done"))

    async def oracle(client: RpcRequester, transcript: Transcript) -> bool:
        return transcript.final_answers == ["done"] and envelope in transcript.answers[0]

    result = asyncio.run(bench.run(Scenario("S08", ("hello",), oracle), "cold", 0, "0", False))
    metrics.close()
    assert result.success
    write_transcripts(tmp_path / "transcripts", (result,))
    saved = json.loads(next((tmp_path / "transcripts").iterdir()).read_text(encoding="utf-8"))
    assert saved["answers"] == [envelope + "done"]
    assert saved["final_answers"] == ["done"]


def test_failed_runs_are_recorded_and_the_campaign_continues(tmp_path: Path) -> None:
    server = FakeServer(context_error=True)
    path = tmp_path / "metrics.jsonl"
    metrics = JsonlMetricsRecorder.open(path)
    bench = _bench(server, metrics, [], _answer("SP 0x20001000"))
    scenario = Scenario("S01", ("hello",), _accept)

    results = asyncio.run(
        bench.campaign([scenario], repetitions=2, seed=0, conditions=["cold"], warmup=False)
    )
    metrics.close()

    assert [(r.success, r.error) for r in results] == [(False, "RpcError")] * 2
    ends = [r for r in _records(path) if r["stage"] == "bench.run"]
    assert [r["attrs"]["error"] for r in ends] == ["RpcError", "RpcError"]


def test_steps_act_on_the_controller_between_prompts(tmp_path: Path) -> None:
    metrics = JsonlMetricsRecorder.open(tmp_path / "metrics.jsonl")
    bench = _bench(FakeServer(), metrics, [], _answer("SP 0x20001000"))
    seen: list[int] = []

    async def new_session(controller: Any, transcript: Transcript) -> None:
        seen.append(len(transcript.answers))
        await controller.new_session()

    async def oracle(client: RpcRequester, transcript: Transcript) -> bool:
        return len(transcript.answers) == 2

    scenario = Scenario("S11", ("first", new_session, "second"), oracle)
    result: RunResult = asyncio.run(bench.run(scenario, "cold", 0, "0" * 32, False))
    metrics.close()
    assert result.success and seen == [1] and len(result.transcript.sessions) == 1


def test_oracle_read_failures_fail_the_run(tmp_path: Path) -> None:
    metrics = JsonlMetricsRecorder.open(tmp_path / "metrics.jsonl")
    bench = _bench(FakeServer(), metrics, [], _answer("SP 0x20001000"))

    async def oracle(client: RpcRequester, transcript: Transcript) -> bool:
        return bool(mi_field({"class": "error", "record": 'error,msg="x"'}, "value"))

    result = asyncio.run(bench.run(Scenario("S01", ("a",), oracle), "cold", 0, "0" * 32, False))
    metrics.close()
    assert (result.success, result.error) == (False, "OracleError")


@pytest.mark.parametrize(
    ("record", "name", "value"),
    [
        ('done,register-values=[{number="13",value="0x200017d0"}]', "value", "0x200017d0"),
        ('done,value="\\"a\\", b",other="c"', "value", '\\"a\\", b'),
        ('done,xvalue="1",value="2"', "value", "2"),
    ],
)
def test_mi_field_reads_the_named_result(record: str, name: str, value: str) -> None:
    assert mi_field({"class": "done", "record": record}, name) == value


@pytest.mark.parametrize(
    "reply",
    [
        {"class": "error", "record": 'error,msg="No symbol"'},
        {"class": "done", "record": "done"},
        {"class": "done"},
        None,
    ],
)
def test_mi_field_rejects_failed_or_incomplete_replies(reply: object) -> None:
    with pytest.raises(OracleError):
        mi_field(reply, "value")


def test_failed_preparation_aborts_the_campaign(tmp_path: Path) -> None:
    metrics = JsonlMetricsRecorder.open(tmp_path / "metrics.jsonl")
    bench = _bench(FakeServer(prepare_error=True), metrics, [], _answer("x"))
    with pytest.raises(BenchError, match="monitor reset halt"):
        asyncio.run(bench.campaign([Scenario("S01", ("a",), _accept)], repetitions=1, seed=0))
    metrics.close()


def test_project_sources_require_the_openai_provider(tmp_path: Path) -> None:
    metrics = JsonlMetricsRecorder.open(tmp_path / "metrics.jsonl")
    server = FakeServer()
    bench = _bench(server, metrics, [], _answer("x"))
    scenario = Scenario("S07", ("a",), _accept, project_sources=True)
    with pytest.raises(ValueError, match="S07 require the openai provider"):
        asyncio.run(bench.campaign([scenario], repetitions=1, seed=0))
    metrics.close()
    assert server.requests == []


def test_scenario_files_must_define_scenarios(tmp_path: Path) -> None:
    valid = tmp_path / "valid.py"
    valid.write_text(
        "from harness import Scenario\n"
        "async def oracle(client, transcript):\n"
        "    return True\n"
        "SCENARIOS = (Scenario('S01', ('hello',), oracle),)\n",
        encoding="utf-8",
    )
    invalid = tmp_path / "invalid.py"
    invalid.write_text("SCENARIOS = ('S01',)\n", encoding="utf-8")
    assert [s.scenario_id for s in load_scenarios([valid])] == ["S01"]
    with pytest.raises(BenchError, match="must define SCENARIOS"):
        load_scenarios([invalid])
    with pytest.raises(ValueError):
        Scenario("bad id", ("a",), _accept)
