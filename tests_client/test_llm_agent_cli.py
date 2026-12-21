# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""The agent CLI and its controller, over a loopback server and a scripted provider."""

import asyncio
import base64
import hashlib
from collections.abc import Callable
from dataclasses import asdict, replace
import json
from pathlib import Path
from uuid import UUID
import sqlite3
from typing import Any

import pytest
from textual.widgets import Input, Select, Static

from silicore_dashboard.audit import AuditContextManager, ProjectContext
from silicore_dashboard.firmware import FirmwareImage, FirmwareWorkspace, firmware_input_digest
from silicore_dashboard.llm.approval import ApprovalRequest, ApprovalResponse
from silicore_dashboard.llm.approval_panel import ApprovalPanel
from silicore_dashboard.llm.confidentiality import TEST_DATA_WARNING, Redactor
from silicore_dashboard.llm.contracts import (
    ActionPlan,
    ContextFact,
    JsonObject,
    MemoryMapContext,
    PlannedAction,
    TargetContext,
    ToolCall,
    ToolDefinition,
)
from silicore_dashboard.llm.controller import (
    AgentController,
    AgentControllerError,
    AgentSettings,
    OpenedSession,
)
from silicore_dashboard.llm.orchestrator import (
    AgentEvent,
    AgentGeneration,
    AgentNotice,
    AgentPlan,
    AgentRunFinished,
    AgentText,
    AgentToolResults,
    RunOutcome,
)
from silicore_dashboard.llm.knowledge import KnowledgeClient
from silicore_dashboard.llm.provider import (
    AuthenticationState,
    GenerationReport,
    LlmSession,
    PromptComposition,
    ProviderError,
    ProviderEvent,
    ProviderStatus,
    ProviderUsage,
    QuotaUsage,
    TextDelta,
    ToolCallProposed,
    TurnFinished,
    ToolResults,
    UserPrompt,
)
from silicore_dashboard.llm.project.details import MAX_PROJECT_DETAILS_BYTES
from silicore_dashboard.llm.recollection import RECOLLECTION_HEADER
from silicore_dashboard.llm.scripted import ScriptedSession, ScriptedTurn
from silicore_dashboard.llm.store import ContextStore, EntryKind, StoreError
from silicore_dashboard.llm.tools import ToolCatalogue
from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.metrics import JsonlMetricsRecorder
from silicore_dashboard.project import LoadedProject, ProjectArtifact
from silicore_dashboard.projects import Projects
from silicore_dashboard.rpc import JsonRpcClient
from pyGdbToolkit.shared.rtos import ProjectDescription
from agent_harness import AgentApp, type_agent, until
from agent_harness import output as console
from rpc_fakes import FakeRpcServer


def _context(context_id: str = "ctx-1") -> TargetContext:
    fact = ContextFact("test", "configuration")
    return TargetContext(
        context_id,
        ContextFact("STM32U585", "lscpu"),
        fact,
        ContextFact("armv8-m.main", "gdb"),
        ContextFact("swd", "ocd"),
        ContextFact("openocd", "server"),
        fact,
        MemoryMapContext((), "gdb"),
        ContextFact(None, "svd", "no SVD loaded"),
    )


def _responses(context: TargetContext | None = None) -> dict[str, Any]:
    return {
        "target.context": json.loads(json.dumps(asdict(context or _context()))),
        "target.status": {"state": "stopped"},
        "mi.execute": {"class": "done", "record": "done", "output": ["observed"]},
    }


def _calls(*calls: ToolCall, text: str = "") -> ScriptedTurn:
    events: list[ProviderEvent] = [TextDelta(text)] if text else []
    events.extend(ToolCallProposed(call) for call in calls)
    return (*events, TurnFinished("tool_calls"))


def _answer(text: str) -> ScriptedTurn:
    return (TextDelta(text), TurnFinished())


_STATUS = ToolCall("s1", "target_status", {})
_READ = ToolCall("r1", "memory_read", {"address": 0x20000000, "length": 4})
_READY = ProviderStatus(True, AuthenticationState.NOT_REQUIRED, "Local scripted provider")


class TrackedSession(ScriptedSession):
    def __init__(
        self,
        session_id: str,
        context: TargetContext,
        tools: tuple[ToolDefinition, ...],
        turns: tuple[ScriptedTurn, ...],
        audit: JsonObject | None = None,
    ) -> None:
        super().__init__(session_id, context, tools, turns, audit)
        self.closed = 0

    async def close(self) -> None:
        self.closed += 1
        await super().close()


class TrackedProvider:
    """Scripted provider recording sessions, status checks and closure."""

    provider_id = "scripted"

    def __init__(self, *turns: ScriptedTurn, status: ProviderStatus = _READY) -> None:
        self.turns = turns
        self.current_status = status
        self.sessions: list[TrackedSession] = []
        self.closed = 0

    async def status(self) -> ProviderStatus:
        return self.current_status

    async def open_session(
        self,
        session_id: str,
        context: TargetContext,
        tools: tuple[ToolDefinition, ...],
        audit: JsonObject | None = None,
    ) -> LlmSession:
        session = TrackedSession(session_id, context, tools, self.turns, audit)
        self.sessions.append(session)
        return session

    async def close(self) -> None:
        self.closed += 1


class Recorder:
    def __init__(self) -> None:
        self.events: list[AgentEvent] = []
        self.requests: list[ApprovalRequest] = []
        self.release = asyncio.Event()
        self.approve = True

    async def approver(self, request: ApprovalRequest) -> ApprovalResponse:
        self.requests.append(request)
        await self.release.wait()
        return request.respond(approved=self.approve)


async def _controller(
    server: FakeRpcServer,
    provider: TrackedProvider,
    recorder: Recorder,
    *,
    store: Path | None = None,
    session_ids: Callable[[], str] | None = None,
    **options: Any,
) -> AgentController:
    client = JsonRpcClient(server.url)
    await client.connect()
    settings = AgentSettings(provider, store_path=store, **options)
    if session_ids is None:
        return AgentController(
            settings, client, approver=recorder.approver, sink=recorder.events.append
        )
    return AgentController(
        settings,
        client,
        approver=recorder.approver,
        sink=recorder.events.append,
        session_ids=session_ids,
    )


def test_switch_project_journals_preserves_sessions_and_guards_active_audits(
    tmp_path: Path,
) -> None:
    paths = (tmp_path / "a.sqlite", tmp_path / "b.sqlite")
    for path in paths:
        with ContextStore(path):
            pass
    recorder = Recorder()
    controller = AgentController(
        AgentSettings(TrackedProvider()),
        JsonRpcClient("ws://127.0.0.1:1"),
        approver=recorder.approver,
        sink=recorder.events.append,
    )
    controller.select_project_store(paths[0])
    controller.conversation_store().create_session("a", "scripted", _context())
    controller._session = OpenedSession("active", _context())
    with pytest.raises(StoreError, match="end the agent session"):
        controller.select_project_store(paths[1])
    controller._session = None
    controller.audit_store().start_audit("active", {})
    with pytest.raises(StoreError, match="stop the audit"):
        controller.select_project_store(paths[1])
    controller.audit_store().stop_audit({})
    controller.select_project_store(paths[1])
    assert controller.sessions() == ()
    controller.select_project_store(paths[0])
    assert controller.sessions()[0].session_id == "a"
    asyncio.run(controller.close())


def test_offline_project_loading_switches_agent_history(tmp_path: Path) -> None:
    projects = Projects(tmp_path / "projects")
    context = ProjectContext(
        "camelot", "/local/source", "/old/server", ProjectDescription("demo", "1", ()), (), "then"
    )
    first = projects.create("first", "1", context)
    projects.create("second", "1", context)
    with ContextStore(first.database) as journal:
        journal.create_session("saved", "scripted", _context())
        journal.append("saved", EntryKind.USER, {"text": "old observation"})

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1", AgentSettings(TrackedProvider()))
        app._projects = projects
        async with app.run_test() as pilot:
            await pilot.pause()
            app._connected = False
            await app.execute_command("project --load first")
            assert app._agent is not None
            assert app._agent.sessions()[0].session_id == "saved"
            assert app._audit.project is None
            await app.execute_command("project --load second")
            assert app._agent.sessions() == ()
            await app.execute_command("project --load first")
            assert app._agent.conversation_store().history("saved")[0].payload == {
                "text": "old observation"
            }

    asyncio.run(exercise())


def test_settings_reject_unbounded_approval_deadlines() -> None:
    for timeout in (0.0, float("inf"), float("nan")):
        with pytest.raises(ValueError, match="approval_timeout"):
            AgentSettings(TrackedProvider(), approval_timeout=timeout)


def test_first_request_transmits_snapshot_and_catalogue_then_runs_policy_allowed_tools() -> None:
    async def exercise() -> None:
        provider = TrackedProvider(
            _calls(ToolCall("s1", "target_observe", {"operation": "status"}), text="Checking\n"),
            _answer("Halted."),
            _answer("Again."),
        )
        recorder = Recorder()
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(server, provider, recorder)
            opened: list[OpenedSession] = []
            outcome = await controller.submit("State?", on_session=opened.append)
            assert outcome.reason == "completed"
            assert outcome.tool_calls == 1
            (session,) = provider.sessions
            assert opened == [OpenedSession(session.session_id, _context())]
            assert controller.session == opened[0]
            assert session.context == _context()
            assert session.tools == ToolCatalogue().definitions(black_box=True)
            assert server.methods[0] == "target.context"
            assert "target.status" in server.methods
            assert recorder.requests == []
            assert [type(event) for event in recorder.events].count(AgentPlan) == 1
            assert isinstance(recorder.events[-1], AgentRunFinished)
            text = "".join(e.text for e in recorder.events if isinstance(e, AgentText))
            assert text == "Checking\nHalted."

            await controller.submit("Again?", on_session=opened.append)
            assert len(opened) == 1
            assert len(provider.sessions) == 1
            await controller.close()

    asyncio.run(exercise())


def test_agent_can_acquire_one_approved_flash_image_without_project(tmp_path: Path) -> None:
    async def exercise() -> None:
        token = "a" * 64
        provider = TrackedProvider(
            _calls(ToolCall("c", "firmware_dump_candidates", {})),
            _calls(
                ToolCall(
                    "d",
                    "firmware_dump_region",
                    {
                        "context_token": token,
                        "region_index": 0,
                        "address": "0x08000000",
                        "length": 4,
                    },
                )
            ),
            _answer("Acquisition complete."),
        )
        recorder = Recorder()
        recorder.release.set()
        responses = _responses()
        responses["firmware.dump.candidates"] = {
            "schema_version": 1,
            "context_token": token,
            "target": {"architecture": "armv7-m"},
            "regions": [
                {
                    "index": 0,
                    "start": 0x08000000,
                    "end": 0x08000004,
                    "kind": "flash",
                    "source": "gdb-server",
                    "qualified": True,
                    "qualification": "readable endpoints",
                }
            ],
        }
        responses["firmware.dump.read"] = {
            "schema_version": 1,
            "status": "readable",
            "address": 0x08000000,
            "size": 4,
            "content": base64.b64encode(b"CODE").decode("ascii"),
        }
        async with FakeRpcServer(responses) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            workspace = FirmwareWorkspace(tmp_path / "workspace")
            controller = AgentController(
                AgentSettings(provider),
                client,
                approver=recorder.approver,
                sink=recorder.events.append,
                firmware_workspace=workspace,
            )
            try:
                outcome = await controller.submit("Acquire the Flash")
                assert outcome.reason == "completed"
                assert outcome.tool_calls == 2
                assert len(recorder.requests) == 2
                assert {"firmware_dump_candidates", "firmware_dump_region"} <= {
                    tool.name for tool in provider.sessions[0].tools
                }
                assert "firmware.dump.read" in server.methods
                assert len(workspace.list_images()) == 1
                results = [
                    item for item in provider.sessions[0].inputs if isinstance(item, ToolResults)
                ]
                assert len(results) == 2
                assert all("Q09ERQ==" not in result.results[0].content for result in results)
            finally:
                await controller.close()

    asyncio.run(exercise())


def test_agent_can_analyze_and_decompile_without_project(tmp_path: Path) -> None:
    class FakeAnalysis:
        provider_id = "ghidra"

        def analyze(self, image: FirmwareImage) -> JsonObject:
            return {
                "schema_version": 1,
                "provider": self.provider_id,
                "input": {"image_id": image.image_id, "sha256": firmware_input_digest(image)},
                "program": {
                    "name": "firmware",
                    "format": "raw",
                    "language_id": "ARM:LE:32:Cortex",
                    "compiler_spec_id": "default",
                    "endianness": "little",
                    "image_base": 0x08000000,
                },
                "functions": [
                    {
                        "start": 0x08000000,
                        "end": 0x08000004,
                        "name": "Reset_Handler",
                        "instructions": [],
                        "memory_references": [],
                        "calls": [],
                        "basic_blocks": [],
                    }
                ],
            }

        def list_functions(
            self, image: FirmwareImage, filter_text: str = ""
        ) -> tuple[list[JsonObject], bool]:
            return [{"address": 0x08000000, "name": "Reset_Handler"}], False

        def decompile(self, image: FirmwareImage, address: str) -> str:
            return "void Reset_Handler(void) {}"

    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        provider = TrackedProvider(
            _calls(ToolCall("a", "firmware_analyze", {"image_id": image.image_id})),
            _calls(ToolCall("f", "firmware_functions", {"image_id": image.image_id})),
            _calls(
                ToolCall(
                    "d",
                    "firmware_decompile",
                    {"image_id": image.image_id, "address": "0x08000000"},
                )
            ),
            _answer("Analysis complete."),
        )
        recorder = Recorder()
        recorder.release.set()
        async with FakeRpcServer(_responses()) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider),
                client,
                approver=recorder.approver,
                sink=recorder.events.append,
                firmware_workspace=workspace,
                analysis_provider=FakeAnalysis(),
            )
            try:
                outcome = await controller.submit("Analyze this image")
                assert outcome.reason == "completed"
                assert outcome.tool_calls == 3
                assert len(recorder.requests) == 3
                assert (image.directory / "analysis" / "ghidra-v1.json").is_file()
                assert {"firmware_analyze", "firmware_functions", "firmware_decompile"} <= {
                    tool.name for tool in provider.sessions[0].tools
                }
                results = [
                    item for item in provider.sessions[0].inputs if isinstance(item, ToolResults)
                ]
                assert len(results) == 3
                assert "Reset_Handler" in results[-1].results[0].content
            finally:
                await controller.close()

    asyncio.run(exercise())


def test_agent_records_conclusion_in_persistent_journal(tmp_path: Path) -> None:
    from test_llm_gateway import _static_analysis

    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        directory = image.directory / "analysis"
        directory.mkdir()
        analysis = directory / "fixture-v1.json"
        analysis.write_text(
            json.dumps(_static_analysis(image.image_id, firmware_input_digest(image)))
        )
        digest = hashlib.sha256(analysis.read_bytes()).hexdigest()
        call = ToolCall(
            "record",
            "firmware_record_conclusion",
            {
                "image_id": image.image_id,
                "provider": "fixture",
                "analysis_sha256": digest,
                "entity_kind": "function",
                "entity_id": "0x8000000",
                "summary": "May initialize",
                "confidence": "low",
                "evidence": "static write reference",
            },
        )
        provider = TrackedProvider(_calls(call), _answer("Interpretation recorded."))
        recorder = Recorder()
        path = tmp_path / "journal.sqlite"
        async with FakeRpcServer(_responses()) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider, store_path=path),
                client,
                firmware_workspace=workspace,
                approver=recorder.approver,
                sink=recorder.events.append,
            )
            try:
                outcome = await controller.submit("Inspect this function")
                assert outcome.reason == "completed"
                assert "firmware_record_conclusion" in {
                    tool.name for tool in provider.sessions[0].tools
                }
                results = [
                    item for item in provider.sessions[0].inputs if isinstance(item, ToolResults)
                ]
                assert len(results) == 1 and not results[0].results[0].is_error
            finally:
                await controller.close()
        with ContextStore(path) as journal:
            (conclusion,) = journal.firmware_conclusions(image.image_id, digest)
            assert (conclusion.summary, conclusion.provider_id) == ("May initialize", "scripted")

    asyncio.run(exercise())


def test_dashboard_approves_agent_firmware_analysis(tmp_path: Path) -> None:
    class FakeAnalysis:
        provider_id = "ghidra"

        def analyze(self, image: FirmwareImage) -> JsonObject:
            return {
                "schema_version": 1,
                "provider": self.provider_id,
                "input": {"image_id": image.image_id, "sha256": firmware_input_digest(image)},
                "program": {
                    "name": "firmware",
                    "format": "raw",
                    "language_id": "ARM:LE:32:Cortex",
                    "compiler_spec_id": "default",
                    "endianness": "little",
                    "image_base": 0x08000000,
                },
                "functions": [],
            }

    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        provider = TrackedProvider(
            _calls(ToolCall("a", "firmware_analyze", {"image_id": image.image_id})),
            _answer("Analysis complete."),
        )
        async with FakeRpcServer(_responses()) as server:
            app = AgentApp(
                server.url,
                AgentSettings(provider),
                firmware_workspace=workspace.root,
                analysis_provider=FakeAnalysis(),
            )
            async with app.run_test(size=(110, 45)) as pilot:
                await until(pilot, lambda: app._connected)
                await type_agent(pilot, app, "Analyze the firmware")
                await until(pilot, lambda: app.query_one(ApprovalPanel).has_class("pending"))
                assert app.query_one("#central-tabs").active == "central-output"
                assert str(app.query_one("#agent-activity", Static).render()) == (
                    "Waiting for your confirmation"
                )
                assert not (image.directory / "analysis" / "ghidra-v1.json").exists()
                await pilot.click("#approval-accept")
                await until(pilot, lambda: "Agent request completed" in console(app))
                assert (image.directory / "analysis" / "ghidra-v1.json").is_file()
                assert "Analysis complete." in console(app)

    asyncio.run(exercise())


def test_agent_identifies_svd_mapped_peripherals_without_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class FakeAnalysis:
        provider_id = "fixture"

        def analyze(self, image: FirmwareImage) -> JsonObject:
            assert image.manifest["target"]["architecture"] == "armv7-m"
            return {
                "schema_version": 1,
                "provider": self.provider_id,
                "input": {"image_id": image.image_id, "sha256": firmware_input_digest(image)},
                "program": {
                    "name": "fw",
                    "format": "raw",
                    "language_id": "ARM:LE:32:Cortex",
                    "compiler_spec_id": "default",
                    "endianness": "little",
                    "image_base": 0x8000000,
                },
                "functions": [
                    {
                        "start": 0x8000000,
                        "end": 0x8000004,
                        "name": "setup",
                        "instructions": [],
                        "calls": [],
                        "basic_blocks": [],
                        "memory_references": [
                            {
                                "source": 0x8000000,
                                "target": 0x40000000,
                                "kind": "WRITE",
                            }
                        ],
                    }
                ],
            }

    async def exercise() -> None:
        image_id = "12345678-1234-5678-1234-567812345678"
        token = "a" * 64
        monkeypatch.setattr("silicore_dashboard.firmware.uuid4", lambda: UUID(image_id))
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        device = {
            "name": "Example",
            "address_unit_bits": 8,
            "peripherals": {
                "UART": {
                    "name": "UART",
                    "base_address": 0x40000000,
                    "registers": [{"name": "CTRL", "address_offset": 0, "size": 32, "fields": []}],
                }
            },
        }
        encoded = json.dumps(device, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        responses = _responses()
        responses["firmware.dump.candidates"] = {
            "schema_version": 1,
            "context_token": token,
            "target": {"architecture": "armv7-m"},
            "regions": [
                {
                    "index": 0,
                    "start": 0x08000000,
                    "end": 0x08000004,
                    "kind": "flash",
                    "source": "gdb-server",
                    "qualified": True,
                    "qualification": "readable endpoints",
                }
            ],
        }
        responses["firmware.dump.read"] = {
            "schema_version": 1,
            "status": "readable",
            "address": 0x08000000,
            "size": 4,
            "content": base64.b64encode(b"CODE").decode("ascii"),
        }
        responses["svd.correlation_snapshot"] = {
            "schema_version": 1,
            "device": device,
            "sha256": hashlib.sha256(encoded.encode()).hexdigest(),
        }
        provider = TrackedProvider(
            _calls(ToolCall("c", "firmware_dump_candidates", {})),
            _calls(
                ToolCall(
                    "d",
                    "firmware_dump_region",
                    {
                        "context_token": token,
                        "region_index": 0,
                        "address": "0x08000000",
                        "length": 4,
                    },
                )
            ),
            _calls(ToolCall("a", "firmware_analyze", {"image_id": image_id})),
            _calls(
                ToolCall(
                    "e",
                    "firmware_hardware_evidence",
                    {"image_id": image_id, "provider": "fixture"},
                )
            ),
            _answer("Static evidence points to UART."),
        )
        recorder = Recorder()
        recorder.release.set()
        async with FakeRpcServer(responses) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider),
                client,
                approver=recorder.approver,
                sink=recorder.events.append,
                firmware_workspace=workspace,
                analysis_provider=FakeAnalysis(),
            )
            try:
                outcome = await controller.submit("Find peripherals used by the firmware")
                assert outcome.reason == "completed" and outcome.tool_calls == 4
                assert len(recorder.requests) == 4
                assert "firmware.dump.read" in server.methods
                assert "svd.correlation_snapshot" in server.methods
                assert workspace.list_images()[0].image_id == image_id
                result = provider.sessions[0].inputs[-1]
                assert isinstance(result, ToolResults)
                page = json.loads(result.results[0].content)["result"]
                assert page["items"][0]["peripheral"] == "UART"
                assert "not proof of runtime access" in page["note"]
            finally:
                await controller.close()

    asyncio.run(exercise())


def test_configured_knowledge_is_advertised_to_the_provider() -> None:
    async def exercise() -> None:
        provider = TrackedProvider(_answer("ready"))
        recorder = Recorder()
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(
                server,
                provider,
                recorder,
                knowledge=KnowledgeClient("http://localhost:8081"),
            )
            try:
                await controller.ensure_session()
                names = {tool.name for tool in provider.sessions[0].tools}
                assert {
                    "knowledge_search",
                    "knowledge_get_document",
                    "knowledge_get_section",
                } <= names
            finally:
                await controller.close()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "status",
    [
        ProviderStatus(False, AuthenticationState.UNAVAILABLE, "runtime missing"),
        ProviderStatus(True, AuthenticationState.REQUIRED, "Run 'copilot login'."),
        ProviderStatus(True, AuthenticationState.EXPIRED, "Sign in again."),
    ],
)
def test_unready_provider_is_reported_before_any_target_access(status: ProviderStatus) -> None:
    async def exercise() -> None:
        provider = TrackedProvider(_answer("never"), status=status)
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(server, provider, Recorder())
            with pytest.raises(AgentControllerError, match=status.message):
                await controller.submit("hello")
            assert server.requests == []
            assert provider.sessions == []
            assert await controller.status() == status
            await controller.close()

    asyncio.run(exercise())


def test_store_retains_the_session_snapshot_and_history(tmp_path: Path) -> None:
    async def exercise() -> None:
        path = tmp_path / "agent.sqlite3"
        provider = TrackedProvider(_answer("Hi."))
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(server, provider, Recorder(), store=path)
            await controller.submit("hello")
            session_id = provider.sessions[0].session_id
            await controller.close()
        with ContextStore(path) as store:
            stored = store.get_session(session_id)
            assert stored.provider_id == "scripted"
            assert store.get_context(session_id) == _context()
            kinds = [entry.kind for entry in store.history(session_id)]
            assert kinds[0] == EntryKind.USER

    asyncio.run(exercise())


def test_new_session_closes_the_previous_one_and_refreshes_the_snapshot() -> None:
    async def exercise() -> None:
        provider = TrackedProvider(_answer("one"))
        responses = _responses()
        async with FakeRpcServer(responses) as server:
            controller = await _controller(server, provider, Recorder())
            await controller.submit("first")
            server.responses["target.context"] = _responses(_context("ctx-2"))["target.context"]
            opened = await controller.new_session()
            assert opened.context.context_id == "ctx-2"
            assert provider.sessions[0].closed == 1
            assert provider.sessions[1].context.context_id == "ctx-2"
            assert opened.session_id != provider.sessions[0].session_id
            await controller.close()

    asyncio.run(exercise())


def test_failed_open_closes_the_provider_session(tmp_path: Path) -> None:
    async def exercise() -> None:
        provider = TrackedProvider(_answer("one"))
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(
                server, provider, Recorder(), store=tmp_path / "a.sqlite3", session_ids=lambda: "s"
            )
            await controller.new_session()
            with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
                await controller.new_session()
            assert [session.closed for session in provider.sessions] == [1, 1]
            assert controller.session is None
            await controller.close()

    asyncio.run(exercise())


def _metric_records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_session_open_records_stage_metrics_without_content(tmp_path: Path) -> None:
    async def exercise() -> None:
        responses = _responses()
        responses["server.status"] = {"ready": True, "log_file": "/srv/log?api_key=hunter2"}
        provider = TrackedProvider(_answer("ok"))
        audit = AuditContextManager(clock=lambda: "2026-01-01T00:00:00+00:00")
        metrics = JsonlMetricsRecorder.open(tmp_path / "metrics.jsonl")
        async with FakeRpcServer(responses) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider, metrics=metrics),
                client,
                approver=Recorder().approver,
                sink=lambda event: None,
                audit=audit,
                session_ids=lambda: "s-1",
            )
            await controller.new_session()
            await controller.close()
        metrics.close()

    asyncio.run(exercise())
    text = (tmp_path / "metrics.jsonl").read_text(encoding="utf-8")
    assert "hunter2" not in text and "STM32U585" not in text
    records = {record["stage"]: record for record in _metric_records(tmp_path / "metrics.jsonl")}
    for stage in (
        "session.provider_status",
        "session.target_context",
        "audit.refresh",
        "session.store_open",
        "session.masking",
        "session.tool_schemas",
        "session.provider_open",
        "session.store",
    ):
        assert records[stage]["status"] == "ok" and records[stage]["session"] == "s-1", stage
    opened = records["session.open"]
    assert opened["attrs"]["provider"] == "scripted"
    assert opened["attrs"]["continuation"] is False
    assert opened["attrs"]["redactions"] == 1 and opened["attrs"]["audit"] is True
    assert opened["attrs"]["context_chars"] > 0
    assert records["session.masking"]["attrs"] == {"redactions": 1, "test_data": False}
    assert records["session.tool_schemas"]["attrs"]["tools"] == len(
        ToolCatalogue().definitions(include_sources=False, include_knowledge=False, black_box=True)
    )
    methods = {
        record["attrs"]["method"]: record["attrs"]["available"]
        for record in _metric_records(tmp_path / "metrics.jsonl")
        if record["stage"] == "audit.rpc"
    }
    assert set(methods) == {
        "rtos.status",
        "target.status",
        "target.cores",
        "svd.peripherals",
        "server.status",
    }
    assert methods["server.status"] is True


def test_requests_record_context_inputs_and_prompt_composition(tmp_path: Path) -> None:
    composition = PromptComposition(4, 1000, 200, 30, 400, 1700)
    path = tmp_path / "metrics.jsonl"

    async def exercise() -> None:
        provider = TrackedProvider(
            (composition, *_calls(_STATUS)), (composition, *_answer("Halted."))
        )
        metrics = JsonlMetricsRecorder.open(path)
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(
                server, provider, Recorder(), metrics=metrics, session_ids=lambda: "s-3"
            )
            await controller.submit("State?")
            await controller.close()
        metrics.close()

    asyncio.run(exercise())
    records = _metric_records(path)
    (context,) = [record for record in records if record["stage"] == "session.context"]
    snapshot = len(json.dumps(asdict(_context()), ensure_ascii=True))
    tools = ToolCatalogue().definitions(black_box=True)
    schemas = sum(len(json.dumps(asdict(tool), ensure_ascii=True)) for tool in tools)
    assert context["session"] == "s-3"
    assert context["attrs"]["snapshot_raw_chars"] == snapshot
    assert context["attrs"]["snapshot_chars"] == snapshot
    assert context["attrs"]["audit_chars"] == 0 and context["attrs"]["audit_raw_chars"] == 0
    assert context["attrs"]["tools"] == len(tools)
    assert context["attrs"]["tool_schema_chars"] == schemas
    assert context["attrs"]["instructions_chars"] > snapshot
    assert context["attrs"]["estimated"] is True
    assert context["attrs"]["estimated_tokens"] == -(
        -(context["attrs"]["instructions_chars"] + schemas) // 4
    )
    inputs = [record for record in records if record["stage"] == "agent.input"]
    assert [(r["round"], r["attrs"]["kind"], r["attrs"]["items"]) for r in inputs] == [
        (0, "prompt", 1),
        (1, "tool_results", 1),
    ]
    assert inputs[0]["attrs"]["chars"] == len("State?")
    assert inputs[1]["attrs"]["chars"] > 0 and inputs[1]["attrs"]["errors"] == 0
    prompts = [record for record in records if record["stage"] == "llm.prompt"]
    assert [record["round"] for record in prompts] == [0, 1]
    assert prompts[0]["attrs"] == {
        "messages": 4,
        "system_bytes": 1000,
        "history_bytes": 200,
        "input_bytes": 30,
        "tool_schema_bytes": 400,
        "request_bytes": 1700,
        "estimated_tokens": 425,
        "estimated": True,
    }


def test_generations_record_reported_usage_and_run_totals(tmp_path: Path) -> None:
    path = tmp_path / "metrics.jsonl"
    report = GenerationReport(1200, 41, 1000, 0.5, 2.5)

    def run(*turns: ScriptedTurn) -> list[dict[str, Any]]:
        async def exercise() -> None:
            metrics = JsonlMetricsRecorder.open(path)
            async with FakeRpcServer(_responses()) as server:
                controller = await _controller(
                    server, TrackedProvider(*turns), Recorder(), metrics=metrics
                )
                await controller.submit("State?")
                await controller.close()
            metrics.close()

        path.unlink(missing_ok=True)
        asyncio.run(exercise())
        return _metric_records(path)

    records = run(
        (*_calls(_STATUS)[:-1], report, TurnFinished("tool_calls")),
        (TextDelta("Halted."), report, TurnFinished()),
    )
    generations = [record for record in records if record["stage"] == "llm.generation"]
    assert [(r["round"], r["status"]) for r in generations] == [(0, "ok"), (1, "ok")]
    assert generations[0]["attrs"] == {
        "usage_available": True,
        "prompt_tokens": 1200,
        "completion_tokens": 41,
        "cached_tokens": 1000,
        "ttft_s": 0.5,
        "provider_duration_s": 2.5,
        "prefill_tps": 400.0,
        "decode_tps": 20.0,
        "finish": "tool_calls",
        "tool_calls": 1,
        "output_chars": 0,
    }
    (outcome,) = [record for record in records if record["stage"] == "agent.run"]
    assert outcome["duration_s"] >= 0
    assert outcome["attrs"] == {
        "reason": "completed",
        "requests": 2,
        "rounds": 1,
        "tool_calls": 1,
        "output_chars": len("Halted."),
        "usage_complete": True,
        "prompt_tokens": 2400,
        "completion_tokens": 82,
        "context_refreshes": 0,
    }

    records = run(_calls(_STATUS), (TextDelta("Halted."), report, TurnFinished()))
    generations = [record for record in records if record["stage"] == "llm.generation"]
    unreported = generations[0]["attrs"]
    assert unreported["usage_available"] is False and unreported["prompt_tokens"] is None
    assert unreported["ttft_s"] is not None and unreported["decode_tps"] is None
    (outcome,) = [record for record in records if record["stage"] == "agent.run"]
    assert outcome["attrs"]["usage_complete"] is False
    assert outcome["attrs"]["prompt_tokens"] is None


def test_token_usage_accumulates_reported_generations_per_session() -> None:
    report = GenerationReport(1200, 41, 1000, 0.5, 2.5)

    async def exercise() -> None:
        recorder = Recorder()
        provider = TrackedProvider(
            (*_calls(_STATUS)[:-1], report, TurnFinished("tool_calls")),
            (TextDelta("Halted."), TurnFinished()),
            (TextDelta("Again."), report, TurnFinished()),
        )
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(server, provider, recorder)
            assert controller.tokens is None
            await controller.submit("State?")
            tokens = controller.tokens
            assert tokens is not None and tokens.last is not None
            assert (tokens.requests, tokens.reported) == (2, 1)
            assert (tokens.prompt_tokens, tokens.completion_tokens) == (1200, 41)
            assert not tokens.last.usage_available and tokens.last.prompt_tokens is None
            generations = [e for e in recorder.events if isinstance(e, AgentGeneration)]
            assert generations[0].prefill_tps == 400.0 and generations[0].decode_tps == 20.0
            await controller.new_session()
            assert controller.tokens is not None and controller.tokens.requests == 0
            await controller.submit("Again?")
            assert controller.tokens is not None and controller.tokens.prompt_tokens == 1200
            await controller.close()
            assert controller.tokens is None

    asyncio.run(exercise())


def test_session_open_records_a_provider_not_ready_error(tmp_path: Path) -> None:
    async def exercise() -> None:
        provider = TrackedProvider(
            _answer("never"),
            status=ProviderStatus(True, AuthenticationState.REQUIRED, "Run 'copilot login'."),
        )
        metrics = JsonlMetricsRecorder.open(tmp_path / "metrics.jsonl")
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(
                server, provider, Recorder(), metrics=metrics, session_ids=lambda: "s-2"
            )
            with pytest.raises(AgentControllerError, match="not ready"):
                await controller.new_session()
            await controller.close()
        metrics.close()

    asyncio.run(exercise())
    records = {record["stage"]: record for record in _metric_records(tmp_path / "metrics.jsonl")}
    assert records["session.provider_status"]["status"] == "ok"
    assert records["session.provider_status"]["attrs"] == {
        "available": True,
        "authentication": "required",
    }
    assert records["session.open"]["status"] == "error"
    assert records["session.open"]["attrs"]["error"] == "AgentControllerError"
    assert "session.target_context" not in records


def test_end_and_close_release_sessions_and_provider_idempotently() -> None:
    async def exercise() -> None:
        provider = TrackedProvider(_answer("one"))
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(server, provider, Recorder())
            assert await controller.end_session() is False
            await controller.new_session()
            assert await controller.end_session() is True
            assert provider.sessions[0].closed == 1
            await controller.close()
            await controller.close()
            assert provider.closed == 1
            with pytest.raises(AgentControllerError, match="closed"):
                await controller.submit("late")

    asyncio.run(exercise())


def test_cancel_interrupts_a_request_waiting_for_the_auditor() -> None:
    async def exercise() -> None:
        provider = TrackedProvider(_calls(_READ))
        recorder = Recorder()
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(server, provider, recorder)
            assert await controller.cancel() is False
            task = asyncio.create_task(controller.submit("Read RAM"))
            while not recorder.requests:
                await asyncio.sleep(0.01)
            assert controller.running
            with pytest.raises(AgentControllerError, match="already running"):
                await controller.submit("again")
            assert await controller.cancel() is True
            outcome = await asyncio.wait_for(task, 2)
            assert outcome.reason == "cancelled"
            assert "mi.execute" not in server.methods
            await controller.close()

    asyncio.run(exercise())


def _secret_context(context_id: str = "ctx-1") -> TargetContext:
    context = _context(context_id)
    return replace(context, mcu=ContextFact("STM32U585", "lscpu password=board-pin"))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"context_limit_chars": 0}, "context_limit_chars must be a positive"),
        ({"context_limit_chars": True}, "context_limit_chars must be a positive"),
        ({"test_data": "true"}, "test_data must be a boolean"),
        ({"recollection_chars": 999}, "at least 1000"),
        ({"context_limit_chars": 3000, "recollection_chars": 2000}, "at least twice"),
    ],
)
def test_settings_validate_context_limits(change: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        AgentSettings(TrackedProvider(), **change)


def test_provider_receives_a_masked_snapshot_while_the_store_keeps_it(tmp_path: Path) -> None:
    async def exercise() -> None:
        path = tmp_path / "agent.sqlite3"
        provider = TrackedProvider(_answer("ok"))
        async with FakeRpcServer(_responses(_secret_context())) as server:
            controller = await _controller(server, provider, Recorder(), store=path)
            opened = await controller.new_session()
            assert opened.redactions == 1
            assert opened.context == _secret_context()
            (session,) = provider.sessions
            assert "board-pin" not in json.dumps(asdict(session.context))
            assert session.context.mcu.source == "lscpu [REDACTED:credential-assignment]"
            usage = controller.usage
            assert usage is not None and usage.used == len(json.dumps(asdict(session.context)))
            await controller.close()
        assert path.stat().st_mode & 0o777 == 0o600
        with ContextStore(path) as store:
            assert store.get_context(opened.session_id) == _secret_context()

    asyncio.run(exercise())


def test_provider_receives_a_masked_audit_context() -> None:
    async def exercise() -> None:
        responses = _responses()
        responses["server.status"] = {"ready": True, "log_file": "/srv/log?api_key=hunter2"}
        provider = TrackedProvider(_answer("ok"))
        audit = AuditContextManager(clock=lambda: "2026-01-01T00:00:00+00:00")
        async with FakeRpcServer(responses) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider),
                client,
                approver=Recorder().approver,
                sink=lambda event: None,
                audit=audit,
            )
            opened = await controller.new_session()
            (session,) = provider.sessions
            assert opened.audit is audit.latest and opened.audit is not None
            assert opened.audit.server.data == responses["server.status"]
            assert opened.redactions == 1
            assert session.audit is not None
            disclosed = session.audit["server"]
            assert isinstance(disclosed, dict) and isinstance(disclosed["data"], dict)
            assert disclosed["data"]["log_file"] == "/srv/log?[REDACTED:credential-assignment]"
            assert session.audit["project"] == {
                "unavailable_reason": "no project is loaded; use the project command"
            }
            assert "svd.peripherals" in server.methods and "rtos.status" in server.methods
            usage = controller.usage
            assert usage is not None
            assert usage.used == len(json.dumps(asdict(session.context))) + len(
                json.dumps(session.audit)
            )
            await controller.close()

    asyncio.run(exercise())


def test_agent_receives_svd_summary_without_discarding_full_audit() -> None:
    async def exercise() -> None:
        responses = _responses()
        responses["svd.peripherals"] = {
            "loaded": True,
            "device": "STM32U5A5",
            "peripherals": [
                {"name": "RCC", "base_address": 0x46020C00, "registers": []},
                {"name": "GPIOA", "base_address": 0x42020000, "registers": []},
            ],
        }
        provider = TrackedProvider(_answer("ok"))
        audit = AuditContextManager(clock=lambda: "2026-01-01T00:00:00+00:00")
        async with FakeRpcServer(responses) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider),
                client,
                approver=Recorder().approver,
                sink=lambda event: None,
                audit=audit,
            )
            opened = await controller.new_session()
            (session,) = provider.sessions
            assert opened.audit is not None
            assert opened.audit.svd.data is not None
            assert len(opened.audit.svd.data["peripherals"]) == 2
            assert session.audit is not None
            assert session.audit["svd"] == {
                "source": "pyGdbServer svd.peripherals",
                "data": {"device": "STM32U5A5", "peripheral_count": 2, "truncated": False},
            }
            await controller.close()

    asyncio.run(exercise())


def test_project_details_are_available_without_source_consent_and_masked(tmp_path: Path) -> None:
    async def exercise() -> None:
        audit = AuditContextManager()
        audit.set_project(
            LoadedProject(
                "zephyr",
                tmp_path,
                "/srv/project?api_key=hunter2",
                (ProjectArtifact("firmware.elf", 1024, "ab" * 32),),
                ProjectDescription("demo", None, ()),
                {},
            )
        )
        provider = TrackedProvider(
            _calls(ToolCall("p1", "project_details", {"section": "identity"})), _answer("ok")
        )
        recorder = Recorder()
        async with FakeRpcServer(_responses()) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider),
                client,
                approver=recorder.approver,
                sink=recorder.events.append,
                audit=audit,
            )
            try:
                outcome = await controller.submit("Inspect project metadata")
                assert outcome.reason == "completed" and not recorder.requests
                session = provider.sessions[0]
                names = {tool.name for tool in session.tools}
                assert "project_details" in names and "read" not in names
                assert "target_context" in names and "target_observe" not in names
                assert session.audit is not None
                assert "hunter2" not in json.dumps(session.audit)
                results = session.inputs[1]
                assert isinstance(results, ToolResults)
                content = results.results[0].content
                assert "hunter2" not in content and "[REDACTED:credential-assignment]" in content
                assert json.loads(content)["result"]["items"][0]["server_path"].startswith("/srv/")
                observed = next(
                    event for event in recorder.events if isinstance(event, AgentToolResults)
                )
                assert "hunter2" in observed.results[0].content
                assert "local.project.details" not in server.methods
            finally:
                await controller.close()
                await client.close()

    asyncio.run(exercise())


def test_agent_can_inspect_saved_firmware_links_without_restoring_sources(tmp_path: Path) -> None:
    from silicore_dashboard.project import load_project
    from silicore_dashboard.project_firmware import link_project_firmware
    from test_firmware import _minimal_elf
    from test_project import FakeProjectRpc, _make_project

    async def exercise() -> None:
        root = tmp_path / "source"
        _make_project(root)
        elf = "output/build/camelot_private/hello.elf"
        (root / elf).write_bytes(_minimal_elf())
        audit = AuditContextManager()
        context = audit.set_project(await load_project(FakeProjectRpc(), root, "camelot"))
        saved = Projects(tmp_path / "projects").create("device", "1", context)
        image = FirmwareWorkspace(saved.firmware).import_image(root / elf)
        link_project_firmware(saved, "application", "hello", elf, image.image_id)
        audit.clear_project()
        provider = TrackedProvider(
            _calls(
                ToolCall("p1", "project_details", {"section": "firmware_links"}),
                ToolCall("p2", "project_details", {"section": "source_roots"}),
            ),
            _answer("ok"),
        )
        recorder = Recorder()
        async with FakeRpcServer(_responses()) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider),
                client,
                approver=recorder.approver,
                sink=recorder.events.append,
                audit=audit,
                saved_project=lambda: saved,
            )
            try:
                outcome = await controller.submit("Inspect saved associations")
                assert outcome.reason == "completed" and not recorder.requests
                session = provider.sessions[0]
                names = {tool.name for tool in session.tools}
                assert "project_details" in names
                assert "read" not in names and "elf_inspect" not in names
                results = session.inputs[1]
                assert isinstance(results, ToolResults)
                page = json.loads(results.results[0].content)["result"]
                assert page["items"][0]["image_id"] == image.image_id
                assert page["items"][0]["status"] == "current"
                assert "do not verify target" in page["limitation"]
                unavailable = json.loads(results.results[1].content)["result"]
                assert "not authorized" in unavailable["unavailable_reason"]
            finally:
                await controller.close()
                await client.close()

    asyncio.run(exercise())


def test_agent_rejects_changed_saved_project_before_disclosure(tmp_path: Path) -> None:
    async def exercise() -> None:
        audit = AuditContextManager()
        context = audit.set_project(
            LoadedProject(
                "zephyr",
                tmp_path,
                "/srv/project",
                (),
                ProjectDescription("demo", None, ()),
                {},
            )
        )
        saved = Projects(tmp_path / "projects").create("device", "1", context)
        audit.clear_project()
        selected = [saved]
        provider = TrackedProvider(
            _calls(ToolCall("p1", "project_details", {"section": "firmware_links"})),
            _answer("ok"),
        )
        async with FakeRpcServer(_responses()) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider),
                client,
                approver=None,
                sink=lambda event: None,
                audit=audit,
                saved_project=lambda: selected[0],
            )
            try:
                await controller.ensure_session()
                selected[0] = replace(saved, snapshot=dict(saved.snapshot))
                await controller.submit("Inspect saved associations")
                results = provider.sessions[0].inputs[1]
                assert isinstance(results, ToolResults)
                assert results.results[0].is_error
                assert "project changed" in results.results[0].content
            finally:
                await controller.close()
                await client.close()

    asyncio.run(exercise())


def test_agent_linked_functions_require_approval_and_mask_results(tmp_path: Path) -> None:
    from silicore_dashboard.analysis import save_analysis_result
    from silicore_dashboard.project import load_project
    from silicore_dashboard.project_firmware import link_project_firmware
    from test_analysis import _analysis_result
    from test_firmware import _minimal_elf
    from test_project import FakeProjectRpc, _make_project

    async def exercise() -> None:
        root = tmp_path / "source"
        _make_project(root)
        elf = "output/build/camelot_private/hello.elf"
        (root / elf).write_bytes(_minimal_elf())
        audit = AuditContextManager()
        context = audit.set_project(await load_project(FakeProjectRpc(), root, "camelot"))
        saved = Projects(tmp_path / "projects").create("device", "1", context)
        image = FirmwareWorkspace(saved.firmware).import_image(root / elf)
        analysis = _analysis_result(image, firmware_input_digest(image))
        analysis["functions"] = [
            {
                "start": 0x8001000,
                "end": 0x8001004,
                "name": "api_key=hunter2",
                "instructions": [],
                "memory_references": [],
                "calls": [],
                "basic_blocks": [],
            }
        ]
        save_analysis_result(image, "ghidra", analysis)
        link_project_firmware(saved, "application", "hello", elf, image.image_id, "ghidra")
        audit.clear_project()
        provider = TrackedProvider(
            _calls(ToolCall("p1", "project_firmware_functions", {"link_id": 1})),
            _answer("ok"),
        )
        recorder = Recorder()
        recorder.release.set()
        async with FakeRpcServer(_responses()) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider),
                client,
                approver=recorder.approver,
                sink=recorder.events.append,
                audit=audit,
                saved_project=lambda: saved,
            )
            try:
                await controller.submit("Inspect linked functions")
                assert len(recorder.requests) == 1
                session = provider.sessions[0]
                assert "project_firmware_functions" in {tool.name for tool in session.tools}
                results = session.inputs[1]
                assert isinstance(results, ToolResults)
                assert not results.results[0].is_error
                assert "hunter2" not in results.results[0].content
                assert "[REDACTED:credential-assignment]" in results.results[0].content
                assert json.loads(results.results[0].content)["result"]["link_id"] == 1
            finally:
                await controller.close()
                await client.close()

    asyncio.run(exercise())


def test_agent_camelot_exchange_uses_saved_project_after_reload(tmp_path: Path) -> None:
    from silicore_dashboard.analysis import save_analysis_result
    from silicore_dashboard.project import load_project
    from silicore_dashboard.project_firmware import link_project_firmware
    from test_analysis import _analysis_result
    from test_firmware import _minimal_elf
    from test_project import FakeProjectRpc, _make_project

    async def exercise() -> None:
        root = tmp_path / "source"
        _make_project(root)
        elf = "output/build/camelot_private/hello.elf"
        (root / elf).write_bytes(_minimal_elf())
        audit = AuditContextManager()
        context = audit.set_project(await load_project(FakeProjectRpc(), root, "camelot"))
        projects = Projects(tmp_path / "projects")
        saved = projects.create("device", "1", context)
        image = FirmwareWorkspace(saved.firmware).import_image(root / elf)
        save_analysis_result(image, "ghidra", _analysis_result(image, firmware_input_digest(image)))
        link_project_firmware(saved, "application", "hello", elf, image.image_id, "ghidra")
        audit.clear_project()
        saved = projects.load("device")
        provider = TrackedProvider(
            _calls(ToolCall("p1", "project_camelot_exchange", {"link_id": 1, "task": "hello"})),
            _answer("ok"),
        )
        recorder = Recorder()
        recorder.release.set()
        async with FakeRpcServer(_responses()) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider),
                client,
                approver=recorder.approver,
                sink=recorder.events.append,
                audit=audit,
                saved_project=lambda: saved,
            )
            try:
                await controller.submit("Compare the exchange area")
                assert len(recorder.requests) == 1
                session = provider.sessions[0]
                assert "project_camelot_exchange" in {tool.name for tool in session.tools}
                results = session.inputs[1]
                assert isinstance(results, ToolResults)
                assert results.results[0].is_error
                assert "exactly one .svcexchange" in results.results[0].content
            finally:
                await controller.close()
                await client.close()

    asyncio.run(exercise())


def test_catalogue_profile_remains_fixed_until_a_new_session(tmp_path: Path) -> None:
    async def exercise() -> None:
        audit = AuditContextManager()
        provider = TrackedProvider(_answer("ready"))
        async with FakeRpcServer(_responses()) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider), client, approver=None, sink=lambda event: None, audit=audit
            )
            try:
                await controller.ensure_session()
                first = provider.sessions[0]
                assert "target_observe" in {tool.name for tool in first.tools}
                audit.set_project(
                    LoadedProject(
                        "zephyr",
                        tmp_path,
                        "/srv/project",
                        (),
                        ProjectDescription("demo", None, ()),
                        {},
                    )
                )
                await controller.ensure_session()
                assert provider.sessions == [first]
                assert "target_observe" in {tool.name for tool in first.tools}
                await controller.new_session()
                names = {tool.name for tool in provider.sessions[1].tools}
                assert "target_context" in names and "target_observe" not in names
                assert "project_details" in names
            finally:
                await controller.close()
                await client.close()

    asyncio.run(exercise())


@pytest.mark.parametrize("first_large", [False, True])
def test_project_details_remain_bounded_after_masking(tmp_path: Path, first_large: bool) -> None:
    async def exercise() -> None:
        audit = AuditContextManager()
        large = ProjectArtifact("x" * 800, 1, "ab")
        artifacts = (large,) if first_large else (ProjectArtifact("safe", 1, "cd"), large)
        audit.set_project(
            LoadedProject(
                "zephyr",
                tmp_path,
                "/srv/project",
                artifacts,
                ProjectDescription("demo", None, ()),
                {},
            )
        )
        provider = TrackedProvider(
            _calls(ToolCall("p1", "project_details", {"section": "artifacts"})), _answer("ok")
        )
        recorder = Recorder()
        async with FakeRpcServer(_responses()) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            controller = AgentController(
                AgentSettings(provider, redactor=Redactor.with_patterns(["x"], defaults=False)),
                client,
                approver=recorder.approver,
                sink=recorder.events.append,
                audit=audit,
            )
            try:
                assert (await controller.submit("Inspect metadata")).reason == "completed"
                results = provider.sessions[0].inputs[1]
                assert isinstance(results, ToolResults)
                result = results.results[0]
                assert len(result.content.encode("utf-8")) <= MAX_PROJECT_DETAILS_BYTES
                assert result.is_error is first_large
                if not first_large:
                    page = json.loads(result.content)["result"]
                    assert len(page["items"]) == 1
                    assert page["has_more"] is True and page["byte_limited"] is True
                assert any(
                    isinstance(event, AgentNotice) and "disclosure limit" in event.message
                    for event in recorder.events
                )
            finally:
                await controller.close()
                await client.close()

    asyncio.run(exercise())


def test_existing_store_files_keep_their_permissions(tmp_path: Path) -> None:
    async def exercise() -> None:
        path = tmp_path / "agent.sqlite3"
        ContextStore(path).close()
        path.chmod(0o640)
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(server, TrackedProvider(), Recorder(), store=path)
            await controller.new_session()
            await controller.close()
        assert path.stat().st_mode & 0o777 == 0o640

    asyncio.run(exercise())


@pytest.mark.parametrize("approve", [True, False])
def test_test_data_preserves_analysis_without_bypassing_approval(approve: bool) -> None:
    async def exercise() -> None:
        pem = "-----BEGIN PRIVATE KEY-----\nTEST-ONLY-KEY\n-----END PRIVATE KEY-----"
        observation = (
            "0x20000000: 00 01 ab ff; pc=0x08000134 <crypto_driver+4>\n"
            "AES.CR=0x1; secret=test-vector\n" + pem
        )
        responses = _responses(_secret_context())
        responses["mi.execute"]["output"] = [observation]
        provider = TrackedProvider(_calls(_READ), _answer("analysed"))
        recorder = Recorder()
        recorder.approve = approve
        recorder.release.set()
        async with FakeRpcServer(responses) as server:
            controller = await _controller(server, provider, recorder, test_data=True)
            prompt = f"Analyse secret=test-vector with test key:\n{pem}"
            await controller.submit(prompt)
            session = provider.sessions[0]
            assert session.context == _secret_context()
            assert session.inputs[0] == UserPrompt(prompt)
            assert len(recorder.requests) == 1
            results = session.inputs[1]
            assert isinstance(results, ToolResults)
            observed = [event for event in recorder.events if isinstance(event, AgentToolResults)][
                0
            ]
            assert results.results == observed.results
            assert results.results[0].is_error is not approve
            assert ("mi.execute" in server.methods) is approve
            if approve:
                document = json.loads(results.results[0].content)
                assert document["result"]["output"] == [observation]
                assert document["truncated"] is False
            notices = [event.message for event in recorder.events if isinstance(event, AgentNotice)]
            assert TEST_DATA_WARNING in notices
            assert not any("Redacted" in message for message in notices)
            await controller.compact()
            await controller.submit("Continue")
            continued = provider.sessions[1].inputs[0]
            assert isinstance(continued, UserPrompt)
            assert prompt in continued.text
            assert controller.session is not None and controller.session.test_data
            await controller.close()

    asyncio.run(exercise())


def test_reaching_the_context_limit_continues_with_a_recollection() -> None:
    async def exercise() -> None:
        provider = TrackedProvider(_answer("x" * 2400))
        recorder = Recorder()
        ids = iter(["first", "second"])
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(
                server,
                provider,
                recorder,
                session_ids=lambda: next(ids),
                context_limit_chars=3000,
                recollection_chars=1500,
            )
            opened: list[OpenedSession] = []
            await controller.submit("measure the clock", on_session=opened.append)
            usage = controller.usage
            assert usage is not None and usage.used >= usage.limit == 3000
            await controller.submit("and now?", on_session=opened.append)
            assert [session.session_id for session in opened] == ["first", "second"]
            assert opened[1].continues == "first"
            assert 0 < opened[1].recollection_chars <= 1500
            notices = [e.message for e in recorder.events if isinstance(e, AgentNotice)]
            assert any("continuing in a new session" in notice for notice in notices)
            assert provider.sessions[0].closed == 1
            (prompt,) = provider.sessions[1].inputs
            assert isinstance(prompt, UserPrompt)
            assert prompt.text.startswith(f"{RECOLLECTION_HEADER}\nSession: first\n")
            assert "Auditor: measure the clock" in prompt.text
            assert prompt.text.endswith("Current auditor request:\nand now?")
            stored = controller.sessions()
            assert [(s.session_id, s.title) for s in stored] == [
                ("first", ""),
                ("second", "continues first"),
            ]
            await controller.close()

    asyncio.run(exercise())


def test_compact_resume_and_sessions() -> None:
    async def exercise() -> None:
        provider = TrackedProvider(_answer("noted"))
        ids = iter(["a", "b", "c", "d"])
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(
                server, provider, Recorder(), session_ids=lambda: next(ids)
            )
            assert controller.sessions() == ()
            with pytest.raises(AgentControllerError, match="no agent session"):
                await controller.compact()
            with pytest.raises(AgentControllerError, match="unknown stored session: z"):
                await controller.resume("z")
            await controller.submit("remember 42")
            compacted = await controller.compact()
            assert (compacted.session_id, compacted.continues) == ("b", "a")
            assert compacted.recollection_chars > 0
            assert controller.sessions(limit=1)[0].session_id == "b"
            resumed = await controller.resume("a")
            assert (resumed.session_id, resumed.continues) == ("c", "a")
            await controller.submit("what was it?")
            prompt = provider.sessions[2].inputs[0]
            assert isinstance(prompt, UserPrompt) and "Auditor: remember 42" in prompt.text
            await controller.end_session()
            empty = await controller.resume("b")
            assert empty.recollection_chars == 0
            assert controller.usage is not None
            await controller.close()

    asyncio.run(exercise())


@pytest.mark.parametrize("size", [(110, 45), (80, 24)])
def test_agent_cli_runs_an_approved_chain_in_the_central_console(size: tuple[int, int]) -> None:
    async def exercise() -> None:
        provider = TrackedProvider(
            _calls(_READ, text="Reading SRAM\n"), _answer("Value \x1b[31mobserved.")
        )
        async with FakeRpcServer(_responses()) as server:
            app = AgentApp(server.url, AgentSettings(provider))
            async with app.run_test(size=size) as pilot:
                await until(pilot, lambda: app._connected)
                await type_agent(pilot, app, "Dump the first word of SRAM")
                await until(pilot, lambda: app.query_one(ApprovalPanel).has_class("pending"))
                assert "mi.execute" not in server.methods
                await pilot.click("#approval-accept")
                await until(pilot, lambda: "Agent request completed" in console(app))
                output = console(app)
                for expected in (
                    "agent› Dump the first word of SRAM",
                    "Agent session",
                    "MCU: STM32U585 (lscpu)",
                    "Debug transport: swd (ocd)",
                    "SVD: unavailable: no SVD loaded (svd)",
                    "Reading SRAM",
                    "Agent plan",
                    "memory_read",
                    "[ok] r1",
                    "Value \ufffd[31mobserved.",
                ):
                    assert expected in output
                assert "mi.execute" in server.methods
                assert app.query_one("#command", Input).value == ""
            assert provider.closed == 1
            assert provider.sessions[0].closed == 1

    asyncio.run(exercise())


def test_agent_activity_tracks_analysis_and_file_access(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        started = asyncio.Event()
        release = asyncio.Event()

        async def paused_submit(
            _controller: AgentController,
            _text: str,
            *,
            on_session: Callable[[OpenedSession], None] | None = None,
        ) -> RunOutcome:
            started.set()
            await release.wait()
            return RunOutcome("completed", "request completed", 0, 0, 0)

        monkeypatch.setattr(AgentController, "submit", paused_submit)
        app = AgentApp(
            "ws://127.0.0.1:1",
            AgentSettings(TrackedProvider(_answer("Done."))),
            connect=False,
        )
        async with app.run_test(size=(110, 45)) as pilot:
            app._connected = True
            task = asyncio.create_task(app._agent_request("Inspect source"))
            await until(pilot, started.is_set)
            activity = app.query_one("#agent-activity", Static)
            assert activity.has_class("active")
            assert str(activity.render()) == "Analysing…"

            app._show_agent_event(
                AgentPlan(
                    ActionPlan(
                        "plan-1",
                        "ctx-1",
                        "Read a source file",
                        (
                            PlannedAction(
                                ToolCall("read-1", "read", {"path": "src/main.c"}),
                                "Read source",
                            ),
                        ),
                    )
                )
            )
            assert str(activity.render()) == "Read file src/main.c"

            app._show_agent_event(
                AgentPlan(
                    ActionPlan(
                        "plan-2",
                        "ctx-1",
                        "Inspect memory",
                        (
                            PlannedAction(
                                ToolCall(
                                    "memory-1",
                                    "memory_read",
                                    {"address": 0x20000000, "length": 4},
                                ),
                                "Read memory",
                            ),
                        ),
                    )
                )
            )
            assert str(activity.render()) == "Execute tool memory_read"
            app._show_agent_event(AgentText("Done."))
            assert not activity.has_class("active")
            release.set()
            await task
            assert not activity.has_class("active")

    asyncio.run(exercise())


def test_agent_cli_commands_are_handled_locally() -> None:
    async def exercise() -> None:
        provider = TrackedProvider(
            _answer("never"),
            status=ProviderStatus(True, AuthenticationState.REQUIRED, "Run 'copilot login'."),
        )
        async with FakeRpcServer(_responses()) as server:
            app = AgentApp(server.url, AgentSettings(provider))
            async with app.run_test(size=(110, 45)) as pilot:
                await until(pilot, lambda: app._connected)
                for command in (
                    "/help",
                    "/STATUS",
                    "/tools",
                    "/cancel",
                    "/end",
                    "/unknown",
                    "/new",
                ):
                    await type_agent(pilot, app, command)
                await until(pilot, lambda: "Agent error" in console(app))
                await app.workers.wait_for_complete()
                output = console(app)
                assert "AGENT COMMANDS" in output
                assert "/tools" in output
                assert "not ready · authentication required" in output
                assert "Run 'copilot login'." in output
                assert "No agent request is running" in output
                assert "No agent session is open" in output
                assert "Unknown agent command: /unknown" in output
                assert "provider scripted is not ready" in output
                assert server.requests == []
                assert provider.sessions == []

    asyncio.run(exercise())


def test_tools_command_lists_current_session_definitions() -> None:
    async def exercise() -> None:
        provider = TrackedProvider(_answer("ready"))
        async with FakeRpcServer(_responses()) as server:
            app = AgentApp(server.url, AgentSettings(provider))
            async with app.run_test(size=(110, 45)) as pilot:
                await until(pilot, lambda: app._connected)
                await type_agent(pilot, app, "Start a session")
                await until(pilot, lambda: "Agent request completed" in console(app))
                await type_agent(pilot, app, "/tools")
                await until(pilot, lambda: "LLM tools exposed" in console(app))
                output = console(app)
                exposed = provider.sessions[0].tools
                assert exposed
                assert all(tool.name in output for tool in exposed)
                assert "target_observe" in output
                assert "Observe one target context" in output
                await type_agent(pilot, app, "/end")
                await until(pilot, lambda: "Agent session closed" in console(app))
                await type_agent(pilot, app, "/tools")
                await until(pilot, lambda: "No agent session is open" in console(app))

    asyncio.run(exercise())


class CreditProvider(TrackedProvider):
    """Provider reporting a quota that shrinks after each read."""

    def __init__(self, *turns: ScriptedTurn) -> None:
        super().__init__(*turns)
        self.remaining = [40.0, 5.0]
        self.reads = 0

    async def usage(self) -> ProviderUsage:
        self.reads += 1
        remaining = self.remaining[min(self.reads, len(self.remaining)) - 1]
        used = round((100 - remaining) * 30)
        return ProviderUsage(
            (
                QuotaUsage("chat", 100.0, 0, None),
                QuotaUsage("premium_interactions", remaining, used, 3000),
            )
        )


class FailingCreditProvider(TrackedProvider):
    async def usage(self) -> ProviderUsage:
        raise ProviderError("Copilot quota query failed; check runtime.")


def _credits(app: SilicoreDashboardApp) -> str:
    return str(app.query_one("#llm-credits", Static).render())


def _tokens(app: SilicoreDashboardApp) -> str:
    return str(app.query_one("#llm-usage", Static).render())


def test_usage_panel_shows_reported_tokens_after_each_request() -> None:
    report = GenerationReport(1200, 41, 1000, 0.5, 2.5)

    async def exercise() -> None:
        provider = TrackedProvider((TextDelta("Done."), report, TurnFinished()))
        async with FakeRpcServer(_responses()) as server:
            app = AgentApp(server.url, AgentSettings(provider))
            async with app.run_test(size=(110, 45)) as pilot:
                await pilot.pause()
                assert "none open" in _tokens(app)
                ids = [child.id for child in app.query_one("#logs-content").children]
                assert ids.index("llm-usage") > ids.index("llm-credits")
                await until(pilot, lambda: app._connected)
                await type_agent(pilot, app, "Summarize")
                await until(pilot, lambda: "Session:" in _tokens(app))
                assert "1200 prompt (1000 cached) · 41 completion" in _tokens(app)
                assert "Prefill 400 tok/s · decode 20 tok/s" in _tokens(app)
                await until(pilot, lambda: "Done." in console(app))
                await type_agent(pilot, app, "/status")
                await until(pilot, lambda: "in 1 request(s)" in console(app))

    asyncio.run(exercise())


def test_credits_panel_sits_below_the_ocd_log_and_refreshes_after_each_request() -> None:
    async def exercise() -> None:
        provider = CreditProvider(_answer("Done."))
        async with FakeRpcServer(_responses()) as server:
            app = AgentApp(server.url, AgentSettings(provider))
            async with app.run_test(size=(110, 45)) as pilot:
                await until(pilot, lambda: "remaining 40.0%" in _credits(app))
                column = app.query_one("#logs-content")
                ids = [child.id for child in column.children]
                assert ids.index("llm-credits") > ids.index("ocd-log")
                ocd = app.query_one("#ocd-log").region
                panel = app.query_one("#llm-credits").region
                assert panel.y >= ocd.bottom and panel.height > 0
                assert "used 60.0%" in _credits(app)
                assert "chat: unlimited" in _credits(app)
                await until(pilot, lambda: app._connected)
                await type_agent(pilot, app, "Summarize")
                await until(pilot, lambda: "remaining 5.0%" in _credits(app))
                assert "used 95.0%" in _credits(app)
                assert provider.reads == 2

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("provider", "expected"),
    [
        (TrackedProvider(), "scripted: credits not reported"),
        (FailingCreditProvider(), "Copilot quota query failed; check runtime."),
    ],
)
def test_credits_panel_reports_missing_or_failed_credits(
    provider: TrackedProvider, expected: str
) -> None:
    async def exercise() -> None:
        app = AgentApp("ws://127.0.0.1:1", AgentSettings(provider), connect=False)
        async with app.run_test(size=(110, 45)) as pilot:
            await until(pilot, lambda: expected in _credits(app))

    asyncio.run(exercise())


def test_credits_panel_explains_disabled_agent() -> None:
    async def exercise() -> None:
        app = AgentApp("ws://127.0.0.1:1", None, connect=False)
        async with app.run_test(size=(110, 45)) as pilot:
            await pilot.pause()
            assert "Agent disabled" in _credits(app)
            assert "Agent disabled" in _tokens(app)

    asyncio.run(exercise())


@pytest.mark.parametrize("connect", [True, False])
def test_agent_cli_explains_how_to_enable_the_agent(connect: bool) -> None:
    async def exercise() -> None:
        async with FakeRpcServer(_responses()) as server:
            app = AgentApp(server.url, None, connect=connect)
            async with app.run_test(size=(110, 45)) as pilot:
                await pilot.pause()
                placeholder = app.query_one("#agent-command", Input).placeholder
                assert "--llm" in placeholder
                for command in ("hello", "/status"):
                    await type_agent(pilot, app, command)
                await app.workers.wait_for_complete()
                assert console(app).count("Agent disabled") == 2
                assert server.requests == []

    asyncio.run(exercise())


def test_agent_cli_requires_a_server_connection() -> None:
    async def exercise() -> None:
        provider = TrackedProvider(_answer("never"))
        app = AgentApp("ws://127.0.0.1:1", AgentSettings(provider), connect=False)
        async with app.run_test(size=(110, 45)) as pilot:
            await type_agent(pilot, app, "hello")
            await type_agent(pilot, app, "/new")
            await app.workers.wait_for_complete()
            assert console(app).count("Not connected to pyGdbServer") == 2
            assert provider.sessions == []

    asyncio.run(exercise())


def test_dashboard_help_lists_agent_commands() -> None:
    async def exercise() -> None:
        app = AgentApp("ws://127.0.0.1:1", None, connect=False)
        async with app.run_test(size=(110, 45)) as pilot:
            await pilot.pause()
            await app.show_help()
            output = console(app)
            assert "AGENT CLI" in output
            assert "/cancel" in output

    asyncio.run(exercise())


def test_agent_cli_continuity_commands() -> None:
    async def exercise() -> None:
        provider = TrackedProvider(_answer("noted"))
        async with FakeRpcServer(_responses(_secret_context())) as server:
            app = AgentApp(server.url, AgentSettings(provider))
            async with app.run_test(size=(110, 45)) as pilot:
                await until(pilot, lambda: app._connected)
                await type_agent(pilot, app, "/sessions")
                await until(pilot, lambda: "No journaled agent session" in console(app))
                await type_agent(pilot, app, "remember 42")
                await until(pilot, lambda: "Agent request completed" in console(app))
                assert "Redacted before disclosure: 1 value(s)" in console(app)
                first = provider.sessions[0].session_id
                for command in ("/status", "/compact", "/sessions", "/resume", "/resume a b"):
                    await type_agent(pilot, app, command)
                    await app.workers.wait_for_complete()
                await type_agent(pilot, app, f"/RESUME {first}")
                await app.workers.wait_for_complete()
                await type_agent(pilot, app, "/resume missing")
                await app.workers.wait_for_complete()
                output = console(app)
                assert "Agent session context:" in output
                assert f"Continues {first}:" in output
                assert "Journaled agent sessions (oldest first)" in output
                assert f"continues {first}" in output
                assert output.count("Unknown agent command: /resume") == 2
                assert "unknown stored session: missing" in output
                assert len(provider.sessions) == 3

    asyncio.run(exercise())


class CataloguedProvider(TrackedProvider):
    """Scripted provider exposing a switchable model catalogue."""

    def __init__(self, *turns: ScriptedTurn) -> None:
        super().__init__(*turns)
        self.served = ("codellama", "qwen3")
        self.model: str | None = "qwen3"

    async def models(self) -> tuple[str, ...]:
        return self.served

    async def select_model(self, model: str) -> None:
        if model not in self.served:
            raise ProviderError("The endpoint does not serve the requested model.")
        self.model = model


def test_model_commands_require_a_catalogue_capable_provider() -> None:
    async def exercise() -> None:
        provider = TrackedProvider(_answer("done"))
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(server, provider, Recorder())
            with pytest.raises(AgentControllerError, match="does not support model listing"):
                await controller.models()
            with pytest.raises(AgentControllerError, match="does not support model selection"):
                await controller.use_model("any")
            await controller.close()

    asyncio.run(exercise())


def test_model_catalogue_is_listed_and_switched_at_runtime() -> None:
    async def exercise() -> None:
        provider = CataloguedProvider(_answer("done"))
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(server, provider, Recorder())
            listing = await controller.models()
            assert listing.models == ("codellama", "qwen3")
            assert listing.current == "qwen3"
            assert await controller.use_model("codellama") is False
            assert provider.model == "codellama"
            await controller.submit("hello")
            assert await controller.use_model("qwen3") is True
            with pytest.raises(ProviderError, match="does not serve"):
                await controller.use_model("missing")
            await controller.close()

    asyncio.run(exercise())


def test_agent_cli_lists_and_switches_models() -> None:
    async def exercise() -> None:
        provider = CataloguedProvider(_answer("Done."))
        async with FakeRpcServer(_responses()) as server:
            app = AgentApp(server.url, AgentSettings(provider))
            async with app.run_test(size=(110, 45)) as pilot:
                await until(pilot, lambda: app._connected)
                await type_agent(pilot, app, "/list")
                await until(pilot, lambda: "Models served by scripted" in console(app))
                assert "* qwen3" in console(app)
                assert "codellama" in console(app)
                await type_agent(pilot, app, "/use codellama")
                await until(pilot, lambda: "Agent model set to codellama" in console(app))
                assert provider.model == "codellama"
                assert "next session" not in console(app)
                await type_agent(pilot, app, "Summarize")
                await until(pilot, lambda: "Agent request completed" in console(app))
                await type_agent(pilot, app, "/use qwen3")
                await until(pilot, lambda: "applies from the next session" in console(app))
                await type_agent(pilot, app, "/use missing")
                await until(pilot, lambda: "Agent error" in console(app))
                await type_agent(pilot, app, "/use")
                await until(pilot, lambda: "Unknown agent command: /use" in console(app))

    asyncio.run(exercise())
