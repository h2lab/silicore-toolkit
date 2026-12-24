# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""A local policy and a fresh target snapshot gate every agent tool dispatch."""

import asyncio
import base64
from collections.abc import Mapping
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Event
from typing import Any

import pytest
from elftools.elf.elffile import ELFFile

from silicore_analysis.camelot import exchange_area_from_elf
from silicore_dashboard.llm.approval import ApprovalRequest, ApprovalResponse
from silicore_dashboard.llm.contracts import (
    ActionEffect,
    ActionPlan,
    ContextFact,
    JsonObject,
    MemoryMapContext,
    PlannedAction,
    PolicyDecision,
    PolicyOutcome,
    TargetContext,
    ToolCall,
)
from silicore_dashboard.llm.gateway import (
    GatewayCancelledError,
    GatewayError,
    MAX_RESULT_BYTES,
    ToolGateway,
    _prepare_plan,
)
from silicore_dashboard.llm.policy import ProtectionPolicy
from silicore_dashboard.llm.store import ContextStore
from silicore_dashboard.llm.tools import ToolCatalogue, ToolValidationError
from silicore_dashboard.analysis import AnalysisError
from silicore_dashboard.firmware import FirmwareImage, FirmwareWorkspace, firmware_input_digest
from silicore_dashboard.metrics import JsonlMetricsRecorder
from silicore_dashboard.rpc import JsonRpcClient, RpcError
from rpc_fakes import FakeRpcServer, RpcFailure


@pytest.mark.parametrize("operation", ["upload", "download"])
@pytest.mark.parametrize("approved", [False, True])
def test_workspace_transfers_require_approval_and_download_stays_local(
    operation: str, approved: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only consent dispatches a transfer, and a binary download never reaches the model."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    filename = "report.txt"
    text = "résultat\n"
    binary = b"\xff\x01private-file"
    encoded = base64.b64encode(binary).decode("ascii")
    method = f"workspace.{operation}"
    args = {"filename": filename}
    if operation == "upload":
        args["content"] = text
    response = (
        {"path": filename, "size": len(text.encode())}
        if operation == "upload"
        else {"filename": filename, "offset": 0, "size": len(binary), "content": encoded}
    )
    requester = RecordingRequester(response=response)

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        assert all(route != method for route, _, _ in requester.requests)
        invocation = json.loads(request.payload_json)["rpc_calls"][0]
        assert invocation["method"] == method
        if operation == "upload":
            assert base64.b64decode(invocation["params"]["content"]).decode("utf-8") == text
        return request.respond(approved=approved)

    async def exercise() -> None:
        plan = _plan(ToolCall("transfer", f"workspace_{operation}", args))
        gateway = ToolGateway(requester, ProtectionPolicy(), approver=approve)
        if not approved:
            with pytest.raises(GatewayError):
                await gateway.execute(plan, _context())
            assert all(route != method for route, _, _ in requester.requests)
            assert not list(tmp_path.iterdir())
            return
        (result,) = await gateway.execute(plan, _context())
        assert not result.is_error
        assert sum(route == method for route, _, _ in requester.requests) == 1
        if operation == "download":
            metadata = json.loads(result.content)["result"]
            path = Path(metadata["local_path"])
            assert path.parent.parent == tmp_path
            assert path.read_bytes() == binary
            assert metadata == {"filename": filename, "local_path": str(path), "size": len(binary)}
            assert encoded not in result.content

    asyncio.run(exercise())


def _context() -> TargetContext:
    known = ContextFact("test", "configuration")
    return TargetContext(
        "ctx-1",
        known,
        ContextFact(None, "configuration", "not declared"),
        known,
        known,
        known,
        known,
        MemoryMapContext((), "toolkit-discovery"),
        known,
    )


def _snapshot(context: TargetContext | None = None) -> dict[str, Any]:
    snapshot: dict[str, Any] = json.loads(json.dumps(asdict(context or _context())))
    return snapshot


def _plan(*calls: ToolCall) -> ActionPlan:
    if not calls:
        calls = (ToolCall("read", "memory_read", {"address": 0x20000000, "length": 4}),)
    return ActionPlan(
        "plan-1",
        "ctx-1",
        "Inspect target",
        tuple(PlannedAction(call, "Audit", (ActionEffect.OBSERVE,)) for call in calls),
    )


def _mi_result(**extra: Any) -> dict[str, Any]:
    return {"class": "done", "record": "done", "output": ["observed"], **extra}


class RecordingPolicy:
    """Explicit test-only policy; never used by production defaults."""

    def __init__(self, outcome: PolicyOutcome = PolicyOutcome.ALLOW) -> None:
        self.outcome = outcome
        self.plans: list[ActionPlan] = []

    def evaluate(self, plan: ActionPlan, context: TargetContext) -> PolicyDecision:
        self.plans.append(plan)
        return PolicyDecision(self.outcome, ("test policy",))


class RecordingRequester:
    """Inject transport failures and cancellation without a live target."""

    def __init__(self, failure: Exception | None = None, response: object = None) -> None:
        self.failure = failure
        self.response = _mi_result() if response is None else response
        self.requests: list[tuple[str, dict[str, Any], float]] = []
        self.started = asyncio.Event()
        self.block_on: str | None = None

    async def request(
        self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        self.requests.append((method, dict(params or {}), timeout))
        if method == self.block_on:
            self.started.set()
            await asyncio.Event().wait()
        if method == "target.context":
            return _snapshot()
        if self.failure is not None:
            raise self.failure
        return self.response


class FirmwareRequester(RecordingRequester):
    """Provide one endpoint-qualified Flash region and one bounded block."""

    async def request(
        self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        if method == "target.context":
            return await super().request(method, params, timeout)
        self.requests.append((method, dict(params or {}), timeout))
        if method == self.block_on:
            self.started.set()
            await asyncio.Event().wait()
        if method == "firmware.dump.candidates":
            return {
                "schema_version": 1,
                "context_token": "a" * 64,
                "target": {"architecture": "armv7-m"},
                "regions": [
                    {
                        "index": 2,
                        "start": 0x08000000,
                        "end": 0x08000004,
                        "kind": "flash",
                        "source": "gdb-server",
                        "qualified": True,
                        "qualification": "readable endpoints",
                    }
                ],
            }
        if method == "firmware.dump.read":
            return {
                "schema_version": 1,
                "status": "readable",
                "address": 0x08000000,
                "size": 4,
                "content": base64.b64encode(b"CODE").decode("ascii"),
            }
        raise AssertionError(f"unexpected method: {method}")


def _firmware_dump_call(**changes: Any) -> ToolCall:
    arguments: dict[str, Any] = {
        "context_token": "a" * 64,
        "region_index": 2,
        "address": "0x08000000",
        "length": 4,
    }
    arguments.update(changes)
    return ToolCall("dump", "firmware_dump_region", arguments)


def test_agent_firmware_dump_requires_approval_and_never_discloses_bytes(tmp_path: Path) -> None:
    requester = FirmwareRequester()
    approvals: list[dict[str, Any]] = []

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        approvals.append(json.loads(request.payload_json))
        return request.respond(approved=True)

    async def exercise() -> None:
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        gateway = ToolGateway(
            requester,
            ProtectionPolicy(firmware_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
        )
        (candidates,) = await gateway.execute(
            _plan(ToolCall("candidates", "firmware_dump_candidates", {})), _context()
        )
        assert not candidates.is_error
        assert json.loads(candidates.content)["result"]["regions"][0]["address"] == "0x8000000"
        (dump,) = await gateway.execute(_plan(_firmware_dump_call()), _context())
        assert not dump.is_error
        result = json.loads(dump.content)["result"]
        assert result["status"] == "complete"
        image = workspace.list_images()[0]
        assert result["image_id"] == image.image_id
        segment = image.manifest["regions"][0]["segments"][0]
        assert (image.directory / segment["path"]).read_bytes() == b"CODE"
        assert "CODE" not in dump.content and "Q09ERQ==" not in dump.content
        assert len(approvals) == 2
        plan = approvals[1]["plan"]["steps"][0]
        assert plan["call"]["arguments"]["address"] == 0x08000000
        assert plan["call"]["arguments"]["length"] == 4
        assert "persistent_change" in plan["effects"]

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "changes",
    [
        {"context_token": "b" * 64},
        {"region_index": 3},
        {"address": "0x08000001"},
        {"length": 3},
    ],
)
def test_agent_dump_rejects_mismatched_candidate_without_reading(
    tmp_path: Path, changes: dict[str, Any]
) -> None:
    requester = FirmwareRequester()

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        return request.respond(approved=True)

    async def exercise() -> None:
        gateway = ToolGateway(
            requester,
            ProtectionPolicy(firmware_enabled=True),
            approver=approve,
            firmware_workspace=FirmwareWorkspace(tmp_path / "workspace"),
        )
        await gateway.execute(_plan(ToolCall("c", "firmware_dump_candidates", {})), _context())
        (result,) = await gateway.execute(_plan(_firmware_dump_call(**changes)), _context())
        assert result.is_error
        assert all(method != "firmware.dump.read" for method, _, _ in requester.requests)
        assert not (tmp_path / "workspace").exists()

    asyncio.run(exercise())


def test_agent_dump_rejected_approval_never_reads_or_persists(tmp_path: Path) -> None:
    requester = FirmwareRequester()

    async def reject(request: ApprovalRequest) -> ApprovalResponse:
        return request.respond(approved=False)

    gateway = ToolGateway(
        requester,
        ProtectionPolicy(firmware_enabled=True),
        approver=reject,
        firmware_workspace=FirmwareWorkspace(tmp_path / "workspace"),
    )
    with pytest.raises(GatewayError, match="rejected"):
        asyncio.run(
            gateway.execute(_plan(ToolCall("c", "firmware_dump_candidates", {})), _context())
        )
    assert all(method != "firmware.dump.candidates" for method, _, _ in requester.requests)
    assert not (tmp_path / "workspace").exists()


def test_agent_dump_requires_a_fresh_snapshot_after_target_change(tmp_path: Path) -> None:
    class ChangingRequester(FirmwareRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "target.select_core":
                self.requests.append((method, dict(params or {}), timeout))
                return _mi_result()
            return await super().request(method, params, timeout)

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        return request.respond(approved=True)

    async def exercise() -> None:
        requester = ChangingRequester()
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        gateway = ToolGateway(
            requester,
            ProtectionPolicy(firmware_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
        )
        (missing,) = await gateway.execute(_plan(_firmware_dump_call()), _context())
        assert missing.is_error and "stale" in missing.content
        await gateway.execute(_plan(ToolCall("c", "firmware_dump_candidates", {})), _context())
        await gateway.execute(
            _plan(ToolCall("select", "target_select_core", {"core": 0})), _context()
        )
        (stale,) = await gateway.execute(_plan(_firmware_dump_call()), _context())
        assert stale.is_error and "stale" in stale.content
        assert all(method != "firmware.dump.read" for method, _, _ in requester.requests)
        assert workspace.list_images() == ()

    asyncio.run(exercise())


def test_agent_dump_denial_and_timeout_leave_no_published_image(tmp_path: Path) -> None:
    requester = FirmwareRequester()
    approvals = 0

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        nonlocal approvals
        approvals += 1
        return request.respond(approved=approvals != 2)

    async def exercise() -> None:
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        gateway = ToolGateway(
            requester,
            ProtectionPolicy(firmware_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
        )
        await gateway.execute(_plan(ToolCall("c", "firmware_dump_candidates", {})), _context())
        with pytest.raises(GatewayError, match="rejected"):
            await gateway.execute(_plan(_firmware_dump_call()), _context())
        assert all(method != "firmware.dump.read" for method, _, _ in requester.requests)
        requester.block_on = "firmware.dump.read"
        (result,) = await gateway.execute(_plan(_firmware_dump_call(timeout=0.01)), _context())
        assert result.is_error and "timed out" in result.content
        assert workspace.list_images() == ()

    asyncio.run(exercise())


def test_agent_dump_reports_unreadable_blocks_without_fabricating_bytes(tmp_path: Path) -> None:
    class UnreadableRequester(FirmwareRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "firmware.dump.read":
                return {
                    "schema_version": 1,
                    "status": "unreadable",
                    "address": 0x08000000,
                    "size": 4,
                    "error": "target read failed",
                }
            return await super().request(method, params, timeout)

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        return request.respond(approved=True)

    async def exercise() -> None:
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        gateway = ToolGateway(
            UnreadableRequester(),
            ProtectionPolicy(firmware_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
        )
        await gateway.execute(_plan(ToolCall("c", "firmware_dump_candidates", {})), _context())
        (dump,) = await gateway.execute(_plan(_firmware_dump_call()), _context())
        result = json.loads(dump.content)["result"]
        assert result["status"] == "unreadable"
        assert result["unreadable_blocks"][0]["error"] == "target read failed"
        assert workspace.list_images()[0].manifest["regions"][0]["segments"] == []

    asyncio.run(exercise())


class AnalysisRequester:
    provider_id = "ghidra"

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def analyze(self, image: FirmwareImage) -> JsonObject:
        self.calls.append(("analyze", image.image_id))
        result = _static_analysis(image.image_id, firmware_input_digest(image))
        result["provider"] = self.provider_id
        result["functions"][0]["name"] = "Reset_Handler"
        return result

    def list_functions(
        self, image: FirmwareImage, filter_text: str = ""
    ) -> tuple[list[JsonObject], bool]:
        self.calls.append(("functions", filter_text))
        return [{"address": 0x8000000, "name": "Reset_Handler"}], False

    def decompile(self, image: FirmwareImage, address: str) -> str:
        self.calls.append(("decompile", address))
        return "void Reset_Handler(void) {}"


def test_agent_path_tools_require_approval_and_dispatch(tmp_path: Path) -> None:
    class PathProvider(AnalysisRequester):
        def explore_paths(
            self, image: FirmwareImage, operation: str, arguments: JsonObject
        ) -> JsonObject:
            self.calls.append((operation, image.image_id))
            return {"operation": operation, "status": "found", "arguments": arguments}

    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        provider = PathProvider()
        approvals: list[str] = []

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            approvals.append(request.payload_json)
            return request.respond(approved=True)

        gateway = ToolGateway(
            RecordingRequester(),
            ProtectionPolicy(firmware_enabled=True, firmware_analysis_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
            analysis_provider=provider,
        )
        common = {"image_id": image.image_id, "start": "0x1000"}
        for name, options, expected in (
            ("firmware_cfg", {"image_id": image.image_id}, "analyze"),
            ("firmware_paths", {**common, "target": "0x2000"}, "paths"),
            ("firmware_reachability", {**common, "target": "0x2000"}, "reachability"),
            ("firmware_check_path", {**common, "path": ["0x1000", "0x1000"]}, "check-path"),
        ):
            (response,) = await gateway.execute(_plan(ToolCall(name, name, options)), _context())
            assert not response.is_error, response.content
            assert provider.calls[-1] == (expected, image.image_id)
        assert len(approvals) == 4

    asyncio.run(exercise())


def test_agent_cfg_preserves_existing_reverse_analysis(tmp_path: Path) -> None:
    class PathProvider(AnalysisRequester):
        def analyze(self, image: FirmwareImage) -> JsonObject:
            result = super().analyze(image)
            result["functions"][0]["name"] = f"revision_{len(self.calls)}"
            return result

        def explore_paths(
            self, image: FirmwareImage, operation: str, arguments: JsonObject
        ) -> JsonObject:
            return {"operation": operation}

    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        gateway = ToolGateway(
            RecordingRequester(),
            ProtectionPolicy(firmware_enabled=True, firmware_analysis_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
            analysis_provider=PathProvider(),
        )
        args = {"image_id": image.image_id}
        (analyzed,) = await gateway.execute(
            _plan(ToolCall("a", "firmware_analyze", args)), _context()
        )
        assert not analyzed.is_error
        base = image.directory / "analysis" / "ghidra-v1.json"
        original = base.read_bytes()
        first_snapshot = (
            image.directory / "analysis" / json.loads(analyzed.content)["result"]["snapshot_file"]
        )
        assert first_snapshot.read_bytes() == original
        (cfg,) = await gateway.execute(_plan(ToolCall("b", "firmware_cfg", args)), _context())
        assert not cfg.is_error, cfg.content
        assert base.read_bytes() == original
        saved = list((image.directory / "analysis").glob("ghidra-cfg-*.json"))
        assert len(saved) == 1
        assert json.loads(saved[0].read_bytes())["functions"][0]["name"] == "revision_2"
        (updated,) = await gateway.execute(
            _plan(ToolCall("c", "firmware_analyze", args)), _context()
        )
        assert not updated.is_error
        assert base.read_bytes() != original
        assert first_snapshot.read_bytes() == original

    asyncio.run(exercise())


def test_agent_can_analyze_and_browse_an_approved_local_image(tmp_path: Path) -> None:
    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        provider = AnalysisRequester()
        approvals: list[dict[str, Any]] = []

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            approvals.append(json.loads(request.payload_json))
            return request.respond(approved=True)

        gateway = ToolGateway(
            RecordingRequester(),
            ProtectionPolicy(firmware_enabled=True, firmware_analysis_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
            analysis_provider=provider,
        )
        (listed,) = await gateway.execute(_plan(ToolCall("l", "firmware_list", {})), _context())
        assert json.loads(listed.content)["result"]["images"][0]["image_id"] == image.image_id
        args = {"image_id": image.image_id}
        (analyzed,) = await gateway.execute(
            _plan(ToolCall("a", "firmware_analyze", args)), _context()
        )
        result = json.loads(analyzed.content)["result"]
        assert result["functions"] == 1
        assert result["language_id"] == "ARM:LE:32:Cortex"
        assert (image.directory / "analysis" / "ghidra-v1.json").is_file()
        assert "Reset_Handler" not in analyzed.content
        (functions,) = await gateway.execute(
            _plan(ToolCall("f", "firmware_functions", {**args, "filter": "reset"})), _context()
        )
        assert json.loads(functions.content)["result"]["functions"][0]["name"] == "Reset_Handler"
        (decompiled,) = await gateway.execute(
            _plan(ToolCall("d", "firmware_decompile", {**args, "address": "0x8000000"})),
            _context(),
        )
        assert "void Reset_Handler" in decompiled.content
        assert provider.calls == [
            ("analyze", image.image_id),
            ("functions", "reset"),
            ("decompile", "0x8000000"),
        ]
        assert len(approvals) == 3
        assert "persistent_change" in approvals[0]["plan"]["steps"][0]["effects"]
        assert "discloses" in str(approvals[2]["policy"]["reasons"])

    asyncio.run(exercise())


def test_agent_can_page_through_local_firmware_images(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        monkeypatch.setattr(workspace, "list_images", lambda: (image,) * 101)
        gateway = ToolGateway(
            RecordingRequester(),
            ProtectionPolicy(firmware_enabled=True),
            firmware_workspace=workspace,
        )
        (first,) = await gateway.execute(_plan(ToolCall("l", "firmware_list", {})), _context())
        first_page = json.loads(first.content)["result"]
        assert len(first_page["images"]) == 100
        assert first_page["next_offset"] == 100
        (last,) = await gateway.execute(
            _plan(ToolCall("l", "firmware_list", {"offset": 100})), _context()
        )
        last_page = json.loads(last.content)["result"]
        assert len(last_page["images"]) == 1
        assert last_page["next_offset"] is None

    asyncio.run(exercise())


def test_agent_analysis_denial_and_errors_do_not_publish_results(tmp_path: Path) -> None:
    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        provider = AnalysisRequester()

        async def reject(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=False)

        policy = ProtectionPolicy(firmware_enabled=True, firmware_analysis_enabled=True)
        gateway = ToolGateway(
            RecordingRequester(),
            policy,
            approver=reject,
            firmware_workspace=workspace,
            analysis_provider=provider,
        )
        call = ToolCall("a", "firmware_analyze", {"image_id": image.image_id})
        with pytest.raises(GatewayError, match="rejected"):
            await gateway.execute(_plan(call), _context())
        assert provider.calls == []

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        class FailingProvider(AnalysisRequester):
            def analyze(self, image: FirmwareImage) -> JsonObject:
                raise AnalysisError("missing architecture metadata")

        gateway = ToolGateway(
            RecordingRequester(),
            policy,
            approver=approve,
            firmware_workspace=workspace,
            analysis_provider=FailingProvider(),
        )
        (missing,) = await gateway.execute(
            _plan(ToolCall("a", "firmware_analyze", {"image_id": "not-found"})), _context()
        )
        assert missing.is_error and "not found" in missing.content
        (failed,) = await gateway.execute(_plan(call), _context())
        assert failed.is_error and "missing architecture metadata" in failed.content
        assert not (image.directory / "analysis" / "ghidra-v1.json").exists()

    asyncio.run(exercise())


def test_agent_dynamic_requires_approval_and_returns_only_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from silicore_dashboard.analysis import dynamic_request

    calls: list[JsonObject] = []

    async def run(
        image: FirmwareImage, arguments: JsonObject, client: Any, saved: Any, context: Any, svd: Any
    ) -> JsonObject:
        calls.append(arguments)
        return {
            "image_id": image.image_id,
            "result_file": "trace.json",
            "result": {
                "status": "bounded",
                "initial_state": {"memory": "sensitive"},
                "trace": [{"tainted": True, "disassembly": "private-code"}],
            },
        }

    monkeypatch.setattr(dynamic_request, "run_dynamic", run)

    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        call = ToolCall(
            "dynamic", "firmware_dynamic", {"image_id": image.image_id, "mode": "target"}
        )

        async def reject(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=False)

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        policy = ProtectionPolicy(firmware_enabled=True)
        gateway = ToolGateway(
            RecordingRequester(), policy, approver=reject, firmware_workspace=workspace
        )
        with pytest.raises(GatewayError, match="rejected"):
            await gateway.execute(_plan(call), _context())
        assert not calls
        gateway = ToolGateway(
            RecordingRequester(), policy, approver=approve, firmware_workspace=workspace
        )
        (result,) = await gateway.execute(_plan(call), _context())
        assert not result.is_error
        assert json.loads(result.content)["result"]["summary"] == {
            "status": "bounded",
            "instructions": 1,
            "tainted_instructions": 1,
            "taint_unavailable": 0,
        }
        assert "sensitive" not in result.content
        assert "private-code" not in result.content

    asyncio.run(exercise())


def test_agent_does_not_publish_when_image_changes_during_analysis(tmp_path: Path) -> None:
    class ChangingProvider(AnalysisRequester):
        def analyze(self, image: FirmwareImage) -> JsonObject:
            result = super().analyze(image)
            manifest = json.loads(image.manifest_path.read_text())
            region = manifest["regions"][0]
            region["start"] += 4
            region["end"] += 4
            region["segments"][0]["start"] += 4
            image.manifest_path.write_text(json.dumps(manifest))
            return result

    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        gateway = ToolGateway(
            RecordingRequester(),
            ProtectionPolicy(firmware_enabled=True, firmware_analysis_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
            analysis_provider=ChangingProvider(),
        )
        (result,) = await gateway.execute(
            _plan(ToolCall("a", "firmware_analyze", {"image_id": image.image_id})), _context()
        )
        assert result.is_error and "digest does not match" in result.content
        assert not (image.directory / "analysis" / "ghidra-v1.json").exists()

    asyncio.run(exercise())


@pytest.mark.parametrize("cancel", [False, True])
def test_agent_analysis_interruption_does_not_publish_result(tmp_path: Path, cancel: bool) -> None:
    started, release, finished = Event(), Event(), Event()

    class SlowProvider(AnalysisRequester):
        def analyze(self, image: FirmwareImage) -> JsonObject:
            started.set()
            release.wait()
            finished.set()
            return super().analyze(image)

    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        gateway = ToolGateway(
            RecordingRequester(),
            ProtectionPolicy(firmware_enabled=True, firmware_analysis_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
            analysis_provider=SlowProvider(),
        )
        try:
            operation = asyncio.create_task(
                gateway.execute(
                    _plan(
                        ToolCall(
                            "a",
                            "firmware_analyze",
                            {"image_id": image.image_id, "timeout": 10 if cancel else 0.1},
                        )
                    ),
                    _context(),
                )
            )
            assert await asyncio.to_thread(started.wait, 2)
            if cancel:
                operation.cancel()
                with pytest.raises(GatewayCancelledError) as error:
                    await operation
                assert error.value.pending_call_id == "a"
                assert "in-flight operation" in str(error.value)
            else:
                (result,) = await operation
                assert result.is_error and "may still be running" in result.content
        finally:
            release.set()
        assert await asyncio.to_thread(finished.wait, 2)
        assert not (image.directory / "analysis" / "ghidra-v1.json").exists()

    asyncio.run(exercise())


def _static_analysis(image_id: str, digest: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "provider": "fixture",
        "input": {"image_id": image_id, "sha256": digest},
        "program": {
            "name": "firmware",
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
                    {"source": 0x8000000, "target": 0x40000000, "kind": "WRITE"},
                    {"source": 0x8000002, "target": 0x50000000, "kind": "READ"},
                ],
            }
        ],
    }


def _svd_snapshot() -> dict[str, Any]:
    device = {
        "name": "Example",
        "address_unit_bits": 8,
        "peripherals": {
            "UART": {
                "name": "UART",
                "base_address": 0x40000000,
                "registers": [
                    {
                        "name": "CTRL",
                        "address_offset": 0,
                        "size": 32,
                        "fields": [{"name": "EN", "bit_offset": 0, "bit_width": 1, "access": None}],
                    }
                ],
            }
        },
    }
    encoded = json.dumps(device, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return {
        "schema_version": 1,
        "device": device,
        "sha256": hashlib.sha256(encoded.encode()).hexdigest(),
    }


def test_agent_records_only_verified_conclusions(tmp_path: Path) -> None:
    class EvidenceRequester(RecordingRequester):
        def __init__(self) -> None:
            super().__init__()
            self.svd = _svd_snapshot()
            self.change_svd = False
            self.change_context = False
            self.context_changed = False
            self.svd_reads = 0

        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "svd.correlation_snapshot":
                self.svd_reads += 1
                if self.change_context:
                    self.context_changed = True
                if self.change_svd and self.svd_reads == 2:
                    changed = _svd_snapshot()
                    changed["device"]["name"] = "different"
                    encoded = json.dumps(
                        changed["device"], sort_keys=True, separators=(",", ":"), ensure_ascii=True
                    )
                    changed["sha256"] = hashlib.sha256(encoded.encode()).hexdigest()
                    return changed
                return self.svd
            if method == "target.context" and self.context_changed:
                return _snapshot(replace(_context(), context_id="different"))
            return await super().request(method, params, timeout)

    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        directory = image.directory / "analysis"
        directory.mkdir()
        path = directory / "fixture-v1.json"
        path.write_text(json.dumps(_static_analysis(image.image_id, firmware_input_digest(image))))
        requester = EvidenceRequester()
        with ContextStore(tmp_path / "journal.sqlite") as store:
            store.create_session("session", "scripted", _context())
            gateway = ToolGateway(
                requester,
                ProtectionPolicy(firmware_enabled=True),
                firmware_workspace=workspace,
                store=store,
            )
            arguments = {
                "image_id": image.image_id,
                "provider": "fixture",
                "analysis_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "entity_kind": "function",
                "entity_id": "0x08000000",
                "summary": "May configure UART",
                "confidence": "medium",
                "evidence": "write to UART CTRL at 0x40000000",
                "svd_sha256": requester.svd["sha256"],
                "suggested_name": "uart_init",
            }

            async def record(args: dict[str, Any], session: str | None = "session") -> Any:
                (result,) = await gateway.execute(
                    _plan(ToolCall("conclusion", "firmware_record_conclusion", args)),
                    _context(),
                    session=session,
                )
                return result

            result = await record(arguments)
            assert not result.is_error
            assert json.loads(result.content)["result"]["status"] == "recorded_unapproved"
            saved = store.firmware_conclusions(image.image_id, arguments["analysis_sha256"])
            assert len(saved) == 1 and saved[0].entity_id == "0x8000000"
            assert saved[0].suggested_name == "uart_init"
            peripheral = {
                **arguments,
                "entity_kind": "peripheral",
                "entity_id": "UART",
            }
            del peripheral["suggested_name"]
            denied_policy = ProtectionPolicy(
                denied_tools=("svd_peripherals",), firmware_enabled=True
            )
            denied = denied_policy.evaluate(
                _plan(ToolCall("blocked", "firmware_record_conclusion", peripheral)), _context()
            )
            assert denied.outcome is PolicyOutcome.DENY
            assert not (await record(peripheral)).is_error
            for changes, expected in (
                ({"analysis_sha256": "0" * 64}, "analysis digest changed"),
                ({"entity_id": "0x08000002"}, "function entry"),
                ({"entity_id": "setup"}, "hexadecimal"),
                ({"image_id": "missing"}, "image not found"),
                ({"svd_sha256": "0" * 64}, "SVD digest changed"),
            ):
                failed = await record({**arguments, **changes})
                assert failed.is_error and expected in failed.content
            failed = await record({**peripheral, "entity_id": "UNKNOWN"})
            assert failed.is_error and "not present" in failed.content
            failed = await record(
                {key: value for key, value in peripheral.items() if key != "svd_sha256"}
            )
            assert failed.is_error and "require an SVD" in failed.content
            failed = await record(arguments, None)
            assert failed.is_error and "active conversation journal" in failed.content
            requester.change_svd = True
            requester.svd_reads = 0
            failed = await record(peripheral)
            assert failed.is_error and "SVD changed while recording" in failed.content
            requester.change_svd = False
            requester.change_context = True
            requester.svd_reads = 0
            failed = await record(peripheral)
            assert failed.is_error and "target context changed" in failed.content
            assert (
                len(store.firmware_conclusions(image.image_id, arguments["analysis_sha256"])) == 2
            )

    asyncio.run(exercise())


def test_agent_resolves_and_pages_indirect_svd_evidence_with_approval(tmp_path: Path) -> None:
    class EvidenceRequester(RecordingRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "svd.correlation_snapshot":
                return _svd_snapshot()
            return await super().request(method, params, timeout)

    class IndirectProvider:
        provider_id = "fixture"

        def analyze(self, image: FirmwareImage) -> JsonObject:
            result = _static_analysis(image.image_id, firmware_input_digest(image))
            result["functions"][0]["instructions"] = [
                {"address": 0x8000000, "bytes": "00bf", "mnemonic": "nop", "operands": []},
                {"address": 0x8000002, "bytes": "00bf", "mnemonic": "nop", "operands": []},
            ]
            return result

        def resolve_indirect(self, image: FirmwareImage) -> JsonObject:
            records: list[Any] = []
            for address in (0x8000000, 0x8000002):
                records.append(
                    {
                        "function_address": 0x8000000,
                        "function": "setup",
                        "instruction_address": address,
                        "address": 0x40000000,
                        "operation": "read",
                        "caller_address": None,
                        "callsite_address": None,
                        "arguments": [],
                        "snapshot_reads": [{"address": 0x8000000, "size": 4, "value": 0x40000000}],
                        "return_calls": [],
                    }
                )
            return {
                "references": records,
                "functions_total": 1,
                "functions_scanned": 1,
                "calls_examined": 0,
                "unresolved_expressions": 3,
                "outside_body_operations": 0,
                "failures": [],
                "truncation_reason": None,
            }

    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        approvals: list[ApprovalRequest] = []

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            approvals.append(request)
            return request.respond(approved=True)

        gateway = ToolGateway(
            EvidenceRequester(),
            ProtectionPolicy(firmware_enabled=True, firmware_analysis_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
            analysis_provider=IndirectProvider(),
        )
        args = {"image_id": image.image_id}
        (analyzed,) = await gateway.execute(
            _plan(ToolCall("analyze", "firmware_analyze", args)), _context()
        )
        assert not analyzed.is_error
        (missing,) = await gateway.execute(
            _plan(
                ToolCall(
                    "missing",
                    "firmware_hardware_evidence",
                    {**args, "provider": "fixture", "view": "references", "include_indirect": True},
                )
            ),
            _context(),
        )
        assert missing.is_error and "indirect analysis" in missing.content
        (resolved,) = await gateway.execute(
            _plan(ToolCall("resolve", "firmware_resolve_indirect", args)), _context()
        )
        assert json.loads(resolved.content)["result"]["references"] == 2
        base = {**args, "provider": "fixture", "view": "indirect_matches", "limit": 1}
        (first_result,) = await gateway.execute(
            _plan(ToolCall("first", "firmware_hardware_evidence", base)), _context()
        )
        first = json.loads(first_result.content)["result"]
        assert first["items"][0]["peripheral"] == "UART"
        assert first["items"][0]["snapshot_reads"][0]["value"] == 0x40000000
        assert first["items"][0]["mapping_confidence"] == "high"
        assert first["unresolved_expressions"] == 3 and first["next_offset"] == 1
        (second_result,) = await gateway.execute(
            _plan(
                ToolCall(
                    "second",
                    "firmware_hardware_evidence",
                    {**base, "offset": 1, "snapshot": first["snapshot"]},
                )
            ),
            _context(),
        )
        assert (
            json.loads(second_result.content)["result"]["items"][0]["instruction_address"]
            == 0x8000002
        )
        combined_args = {
            **args,
            "provider": "fixture",
            "view": "matches",
            "include_indirect": True,
            "limit": 1,
        }
        (combined_result,) = await gateway.execute(
            _plan(ToolCall("combined", "firmware_hardware_evidence", combined_args)), _context()
        )
        combined = json.loads(combined_result.content)["result"]
        assert combined["total"] == 3
        assert combined["indirect_scan"]["unresolved_expressions"] == 3
        assert "snapshot" in str(json.loads(approvals[-1].payload_json)["policy"]["reasons"])
        (combined_next,) = await gateway.execute(
            _plan(
                ToolCall(
                    "combined-next",
                    "firmware_hardware_evidence",
                    {**combined_args, "offset": 1, "snapshot": combined["snapshot"]},
                )
            ),
            _context(),
        )
        item = json.loads(combined_next.content)["result"]["items"][0]
        assert item["reconstruction"]["snapshot_reads"][0]["value"] == 0x40000000
        (combined_raw,) = await gateway.execute(
            _plan(
                ToolCall(
                    "combined-raw",
                    "firmware_hardware_evidence",
                    {**args, "provider": "fixture", "view": "references", "include_indirect": True},
                )
            ),
            _context(),
        )
        raw_items = json.loads(combined_raw.content)["result"]["items"]
        assert len(raw_items) == 4
        assert raw_items[2]["reconstruction"]["snapshot_reads"][0]["value"] == 0x40000000
        sidecar = image.directory / "analysis" / "fixture-indirect-v1.json"
        changed = json.loads(sidecar.read_text())
        changed["truncation_reason"] = "test limit"
        sidecar.write_text(json.dumps(changed))
        (changed_page,) = await gateway.execute(
            _plan(
                ToolCall(
                    "changed",
                    "firmware_hardware_evidence",
                    {**base, "offset": 1, "snapshot": first["snapshot"]},
                )
            ),
            _context(),
        )
        assert changed_page.is_error and "changed" in changed_page.content
        (combined_changed,) = await gateway.execute(
            _plan(
                ToolCall(
                    "combined-changed",
                    "firmware_hardware_evidence",
                    {**combined_args, "offset": 1, "snapshot": combined["snapshot"]},
                )
            ),
            _context(),
        )
        assert combined_changed.is_error and "changed" in combined_changed.content
        assert len(approvals) == 10
        path = image.directory / "analysis" / "fixture-v1.json"
        path.write_text(path.read_text() + " ")
        (stale,) = await gateway.execute(
            _plan(ToolCall("stale", "firmware_hardware_evidence", base)), _context()
        )
        assert stale.is_error and "stale" in stale.content

    asyncio.run(exercise())


@pytest.mark.parametrize("failure", ["malformed", "changed-image"])
def test_agent_does_not_publish_invalid_indirect_analysis(failure: str, tmp_path: Path) -> None:
    class InvalidProvider:
        provider_id = "fixture"

        def analyze(self, image: FirmwareImage) -> JsonObject:
            return _static_analysis(image.image_id, firmware_input_digest(image))

        def resolve_indirect(self, image: FirmwareImage) -> JsonObject:
            if failure == "changed-image":
                artifact = image.directory / image.manifest["artifacts"][0]["path"]
                artifact.write_bytes(b"FAIL")
            return {
                "references": [],
                "functions_total": 1,
                "functions_scanned": 1,
                "calls_examined": 0,
                "unresolved_expressions": 0,
                "outside_body_operations": 0,
                "failures": [],
                "truncation_reason": None,
                **({"unexpected": True} if failure == "malformed" else {}),
            }

    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        gateway = ToolGateway(
            RecordingRequester(),
            ProtectionPolicy(firmware_enabled=True, firmware_analysis_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
            analysis_provider=InvalidProvider(),
        )
        args = {"image_id": image.image_id}
        (analyzed,) = await gateway.execute(
            _plan(ToolCall("analyze", "firmware_analyze", args)), _context()
        )
        assert not analyzed.is_error
        (result,) = await gateway.execute(
            _plan(ToolCall("resolve", "firmware_resolve_indirect", args)), _context()
        )
        assert result.is_error
        expected = "invalid indirect analysis" if failure == "malformed" else "digest"
        assert expected in result.content
        assert not (image.directory / "analysis" / "fixture-indirect-v1.json").exists()

    asyncio.run(exercise())


def test_indirect_evidence_respects_svd_prohibition() -> None:
    policy = ProtectionPolicy(denied_tools=("svd_peripherals",), firmware_enabled=True)
    args = {"image_id": "id", "provider": "fixture"}
    matches = _plan(
        ToolCall("m", "firmware_hardware_evidence", {**args, "view": "indirect_matches"})
    )
    references = _plan(
        ToolCall("r", "firmware_hardware_evidence", {**args, "view": "indirect_references"})
    )
    combined_matches = _plan(
        ToolCall(
            "c", "firmware_hardware_evidence", {**args, "view": "matches", "include_indirect": True}
        )
    )
    combined_references = _plan(
        ToolCall(
            "cr",
            "firmware_hardware_evidence",
            {**args, "view": "references", "include_indirect": True},
        )
    )
    assert policy.evaluate(matches, _context()).outcome is PolicyOutcome.DENY
    assert policy.evaluate(references, _context()).outcome is PolicyOutcome.REQUIRE_APPROVAL
    assert policy.evaluate(combined_matches, _context()).outcome is PolicyOutcome.DENY
    decision = policy.evaluate(combined_references, _context())
    assert decision.outcome is PolicyOutcome.REQUIRE_APPROVAL
    assert any("snapshot" in reason for reason in decision.reasons)


def test_agent_hardware_evidence_correlates_svd_and_paginates_without_svd(
    tmp_path: Path,
) -> None:
    class EvidenceRequester(RecordingRequester):
        def __init__(self) -> None:
            super().__init__()
            self.svd = _svd_snapshot()

        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "svd.correlation_snapshot":
                self.requests.append((method, dict(params or {}), timeout))
                return self.svd
            return await super().request(method, params, timeout)

    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        directory = image.directory / "analysis"
        directory.mkdir()
        data = _static_analysis(image.image_id, firmware_input_digest(image))
        (directory / "fixture-v1.json").write_text(json.dumps(data))
        requester = EvidenceRequester()
        approvals: list[ApprovalRequest] = []

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            approvals.append(request)
            return request.respond(approved=True)

        gateway = ToolGateway(
            requester,
            ProtectionPolicy(firmware_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
        )
        base = {"image_id": image.image_id, "provider": "fixture"}
        (result,) = await gateway.execute(
            _plan(ToolCall("p", "firmware_hardware_evidence", base)), _context()
        )
        page = json.loads(result.content)["result"]
        assert page["items"] == [{"peripheral": "UART", "functions": 1, "matches": 1}]
        assert page["svd_device"] == "Example" and page["total"] == 1
        assert page["matched_count"] == 1 and page["unmatched_count"] == 1
        (result,) = await gateway.execute(
            _plan(ToolCall("m", "firmware_hardware_evidence", {**base, "view": "matches"})),
            _context(),
        )
        matched = json.loads(result.content)["result"]["items"][0]
        assert (matched["register"], matched["operation"], matched["confidence"]) == (
            "CTRL",
            "write",
            "high",
        )
        assert matched["field_candidates"][0]["name"] == "EN"
        assert "evidence" in matched and matched["instruction_address"] == 0x8000000
        (result,) = await gateway.execute(
            _plan(ToolCall("u", "firmware_hardware_evidence", {**base, "view": "unmatched"})),
            _context(),
        )
        assert json.loads(result.content)["result"]["items"][0]["address"] == 0x50000000
        snapshot_requests = sum(
            method == "svd.correlation_snapshot" for method, _, _ in requester.requests
        )
        (result,) = await gateway.execute(
            _plan(
                ToolCall(
                    "r", "firmware_hardware_evidence", {**base, "view": "references", "limit": 1}
                )
            ),
            _context(),
        )
        first = json.loads(result.content)["result"]
        assert first["next_offset"] == 1
        (result,) = await gateway.execute(
            _plan(
                ToolCall(
                    "r2",
                    "firmware_hardware_evidence",
                    {
                        **base,
                        "view": "references",
                        "offset": 1,
                        "limit": 1,
                        "snapshot": first["snapshot"],
                    },
                )
            ),
            _context(),
        )
        assert json.loads(result.content)["result"]["items"][0]["address"] == 0x50000000
        assert (
            sum(method == "svd.correlation_snapshot" for method, _, _ in requester.requests)
            == snapshot_requests
        )
        requester.svd["device"]["name"] = "Changed"
        encoded = json.dumps(
            requester.svd["device"], sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        requester.svd["sha256"] = hashlib.sha256(encoded.encode()).hexdigest()
        (result,) = await gateway.execute(
            _plan(
                ToolCall(
                    "p2",
                    "firmware_hardware_evidence",
                    {**base, "offset": 1, "snapshot": page["snapshot"]},
                )
            ),
            _context(),
        )
        assert result.is_error and "changed" in result.content
        (directory / "fixture-v1.json").write_text(json.dumps(data) + " ")
        (result,) = await gateway.execute(
            _plan(
                ToolCall(
                    "r3",
                    "firmware_hardware_evidence",
                    {**base, "view": "references", "offset": 1, "snapshot": first["snapshot"]},
                )
            ),
            _context(),
        )
        assert result.is_error and "changed" in result.content
        assert len(approvals) == 7

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "failure", ["no-svd", "bad-digest", "wrong-image", "wrong-base", "outside"]
)
def test_agent_hardware_evidence_reports_invalid_or_unavailable_data(
    tmp_path: Path, failure: str
) -> None:
    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        directory = image.directory / "analysis"
        directory.mkdir()
        data = _static_analysis(
            "other" if failure == "wrong-image" else image.image_id, firmware_input_digest(image)
        )
        if failure == "wrong-base":
            data["program"]["image_base"] = 0
        result_path = directory / "fixture-v1.json"
        if failure == "outside":
            outside = tmp_path / "outside.json"
            outside.write_text(json.dumps(data))
            result_path.symlink_to(outside)
        else:
            result_path.write_text(json.dumps(data))
        snapshot = _svd_snapshot()
        snapshot["sha256"] = "b" * 64
        requester = RecordingRequester(
            failure=RpcError(-32000, "no SVD device is loaded") if failure == "no-svd" else None,
            response=snapshot,
        )

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        gateway = ToolGateway(
            requester,
            ProtectionPolicy(firmware_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
        )
        (result,) = await gateway.execute(
            _plan(
                ToolCall(
                    "e",
                    "firmware_hardware_evidence",
                    {"image_id": image.image_id, "provider": "fixture"},
                )
            ),
            _context(),
        )
        expected = {
            "no-svd": "no SVD device is loaded",
            "bad-digest": "digest mismatch",
            "wrong-image": "does not match",
            "wrong-base": "image base does not match",
            "outside": "inside its image directory",
        }[failure]
        assert result.is_error and expected in result.content

    asyncio.run(exercise())


@pytest.mark.parametrize("change", ["address", "bytes"])
def test_agent_does_not_disclose_evidence_from_changed_image(tmp_path: Path, change: str) -> None:
    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        directory = image.directory / "analysis"
        directory.mkdir()
        data = _static_analysis(image.image_id, firmware_input_digest(image))
        (directory / "fixture-v1.json").write_text(json.dumps(data))

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        requester = RecordingRequester(response=_svd_snapshot())
        gateway = ToolGateway(
            requester,
            ProtectionPolicy(firmware_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
        )
        base = {"image_id": image.image_id, "provider": "fixture"}
        (first,) = await gateway.execute(
            _plan(
                ToolCall(
                    "first",
                    "firmware_hardware_evidence",
                    {**base, "view": "references", "limit": 1},
                )
            ),
            _context(),
        )
        page = json.loads(first.content)["result"]
        assert page["next_offset"] == 1

        manifest = json.loads(image.manifest_path.read_text())
        region = manifest["regions"][0]
        segment = region["segments"][0]
        if change == "address":
            region["start"] += 4
            region["end"] += 4
            segment["start"] += 4
        else:
            (image.directory / segment["path"]).write_bytes(b"EDIT")
            digest = hashlib.sha256(b"EDIT").hexdigest()
            segment["sha256"] = digest
            manifest["artifacts"][0]["sha256"] = digest
        image.manifest_path.write_text(json.dumps(manifest))

        (continued,) = await gateway.execute(
            _plan(
                ToolCall(
                    "next",
                    "firmware_hardware_evidence",
                    {**base, "view": "references", "offset": 1, "snapshot": page["snapshot"]},
                )
            ),
            _context(),
        )
        assert continued.is_error and "digest does not match" in continued.content
        (result,) = await gateway.execute(
            _plan(
                ToolCall(
                    "e",
                    "firmware_hardware_evidence",
                    base,
                )
            ),
            _context(),
        )
        assert result.is_error and "digest does not match" in result.content
        assert "setup" not in result.content
        assert not any(method == "svd.correlation_snapshot" for method, _, _ in requester.requests)

    asyncio.run(exercise())


def test_firmware_evidence_page_preserves_complete_records_within_result_limit(
    tmp_path: Path,
) -> None:
    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        directory = image.directory / "analysis"
        directory.mkdir()
        data = _static_analysis(image.image_id, firmware_input_digest(image))
        for reference in data["functions"][0]["memory_references"]:
            reference["kind"] = "R" * 30000
        (directory / "fixture-v1.json").write_text(json.dumps(data))

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        gateway = ToolGateway(
            RecordingRequester(),
            ProtectionPolicy(firmware_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
        )
        args = {"image_id": image.image_id, "provider": "fixture", "view": "references"}
        (first,) = await gateway.execute(
            _plan(ToolCall("p1", "firmware_hardware_evidence", args)), _context()
        )
        page = json.loads(first.content)["result"]
        assert len(first.content) <= MAX_RESULT_BYTES
        assert len(page["items"]) == 1 and page["next_offset"] == 1
        assert page["items"][0]["reference_kind"] == "R" * 30000
        (second,) = await gateway.execute(
            _plan(
                ToolCall(
                    "p2",
                    "firmware_hardware_evidence",
                    {**args, "offset": 1, "snapshot": page["snapshot"]},
                )
            ),
            _context(),
        )
        last = json.loads(second.content)["result"]
        assert len(second.content) <= MAX_RESULT_BYTES
        assert len(last["items"]) == 1 and last["next_offset"] is None
        assert last["items"][0]["reference_kind"] == "R" * 30000
        data["functions"][0]["memory_references"][0]["kind"] = "R" * 60000
        (directory / "fixture-v1.json").write_text(json.dumps(data))
        (oversized,) = await gateway.execute(
            _plan(ToolCall("p3", "firmware_hardware_evidence", args)), _context()
        )
        assert oversized.is_error and "record exceeds" in oversized.content

    asyncio.run(exercise())


def test_firmware_input_and_operation_views_are_svd_free(tmp_path: Path) -> None:
    async def exercise() -> None:
        source = tmp_path / "firmware.bin"
        source.write_bytes(b"CODE")
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(source, 0x08000000)
        directory = image.directory / "analysis"
        directory.mkdir()
        data = _static_analysis(image.image_id, firmware_input_digest(image))
        function = data["functions"][0]
        function["end"] = 0x08000008
        function["instructions"] = [
            {"address": 0x08000000, "bytes": "6800", "mnemonic": "ldr", "operands": []},
            {"address": 0x08000002, "bytes": "6000", "mnemonic": "str", "operands": []},
            {"address": 0x08000004, "bytes": "f000", "mnemonic": "bl", "operands": ["recv"]},
            {"address": 0x08000006, "bytes": "f000", "mnemonic": "bl", "operands": ["memcpy"]},
        ]
        function["calls"] = [
            {"source": 0x08000004, "target": 0x08000100, "target_name": "zsock_recv"},
            {"source": 0x08000006, "target": 0x08000110, "target_name": "memcpy"},
        ]
        (directory / "fixture-v1.json").write_text(json.dumps(data))

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        requester = RecordingRequester()
        gateway = ToolGateway(
            requester,
            ProtectionPolicy(firmware_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
        )
        for view in ("input_sources", "sensitive_operations"):
            (result,) = await gateway.execute(
                _plan(
                    ToolCall(
                        f"evidence-{view}",
                        "firmware_hardware_evidence",
                        {"image_id": image.image_id, "provider": "fixture", "view": view},
                    )
                ),
                _context(),
            )
            assert not result.is_error
            page = json.loads(result.content)["result"]
            assert page["view"] == view
            assert page["svd_sha256"] is None
            if view == "input_sources":
                assert page["items"] == [
                    {
                        "kind": "network",
                        "function": "setup",
                        "function_address": 0x08000000,
                        "instruction_address": 0x08000004,
                        "target_name": "zsock_recv",
                        "target_address": 0x08000100,
                    }
                ]
            else:
                kinds = {item["kind"] for item in page["items"]}
                assert {"memory_access", "copy"} <= kinds
        args = {
            "image_id": image.image_id,
            "provider": "fixture",
            "view": "call_paths",
            "limit": 1,
        }
        (first,) = await gateway.execute(
            _plan(ToolCall("call-paths", "firmware_hardware_evidence", args)), _context()
        )
        assert not first.is_error
        page = json.loads(first.content)["result"]
        assert page["svd_sha256"] is None and page["next_offset"] == 1
        assert "not call order" in page["note"] and "data dependency" in page["note"]
        assert page["items"][0]["dependency"] == "call"
        assert page["items"][0]["source"]["target_name"] == "zsock_recv"
        assert page["items"][0]["function_addresses"] == [0x08000000]
        assert page["call_graph_scan"]["unmapped_call_count"] == 2
        (second,) = await gateway.execute(
            _plan(
                ToolCall(
                    "call-paths-next",
                    "firmware_hardware_evidence",
                    {**args, "offset": 1, "snapshot": page["snapshot"]},
                )
            ),
            _context(),
        )
        assert not second.is_error
        assert json.loads(second.content)["result"]["items"] != page["items"]
        (indirect,) = await gateway.execute(
            _plan(
                ToolCall(
                    "call-paths-indirect",
                    "firmware_hardware_evidence",
                    {**args, "include_indirect": True},
                )
            ),
            _context(),
        )
        assert indirect.is_error and "include_indirect applies only" in indirect.content
        assert not any(method == "svd.correlation_snapshot" for method, _, _ in requester.requests)
        (exchange,) = await gateway.execute(
            _plan(
                ToolCall(
                    "exchange",
                    "firmware_hardware_evidence",
                    {"image_id": image.image_id, "provider": "fixture", "view": "camelot_exchange"},
                )
            ),
            _context(),
        )
        assert exchange.is_error and "requires one ELF" in exchange.content

    asyncio.run(exercise())


@pytest.mark.parametrize("bounds", ["matching", "missing", "inconsistent", "no_section", "pie"])
def test_camelot_exchange_evidence_is_bound_to_the_analyzed_elf(
    tmp_path: Path, bounds: str
) -> None:
    if shutil.which("gcc") is None:
        pytest.skip("gcc is required")
    source = tmp_path / "exchange.c"
    end = (
        ""
        if bounds == "missing"
        else f".globl _e_svcexchange\\n.set _e_svcexchange,exchange+"
        f"{128 if bounds == 'matching' else 127}\\n"
    )
    section = "" if bounds == "no_section" else '__attribute__((section(".svcexchange"), used)) '
    source.write_text(
        f"{section}char exchange[128];\n"
        '__asm__(".globl _s_svcexchange\\n.set _s_svcexchange,exchange\\n'
        f'{end}");\n'
        "int main(void) { return 0; }\n"
    )
    elf_path = tmp_path / "exchange.elf"
    mode = "-pie" if bounds == "pie" else "-no-pie"
    subprocess.run(["gcc", mode, str(source), "-o", str(elf_path)], check=True)
    expected_error = (
        "exactly one .svcexchange"
        if bounds == "no_section"
        else ("requires an executable ELF" if bounds == "pie" else "missing, ambiguous or disagree")
    )
    if bounds == "matching":
        with elf_path.open("rb") as stream:
            section = ELFFile(stream).get_section_by_name(".svcexchange")
            expected_start = int(section["sh_addr"])
    else:
        with elf_path.open("rb") as stream:
            with pytest.raises(ValueError, match=expected_error):
                exchange_area_from_elf(ELFFile(stream))

    async def exercise() -> None:
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        image = workspace.import_image(elf_path)
        directory = image.directory / "analysis"
        directory.mkdir()
        (directory / "fixture-v1.json").write_text(
            json.dumps(_static_analysis(image.image_id, firmware_input_digest(image)))
        )

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        requester = RecordingRequester()
        gateway = ToolGateway(
            requester,
            ProtectionPolicy(firmware_enabled=True),
            approver=approve,
            firmware_workspace=workspace,
        )
        args = {"image_id": image.image_id, "provider": "fixture", "view": "camelot_exchange"}
        (result,) = await gateway.execute(
            _plan(ToolCall("exchange", "firmware_hardware_evidence", args)), _context()
        )
        if bounds != "matching":
            assert result.is_error and expected_error in result.content
            return
        assert not result.is_error
        page = json.loads(result.content)["result"]
        assert page["analysis_input_sha256"] == firmware_input_digest(image)
        assert page["items"] == [
            {
                "start": expected_start,
                "end": expected_start + 128,
                "size": 128,
                "section": ".svcexchange",
                "start_symbol": "_s_svcexchange",
                "end_symbol": "_e_svcexchange",
            }
        ]
        assert "does not identify the OS" in page["note"]
        assert not any(method == "svd.correlation_snapshot" for method, _, _ in requester.requests)
        (stale,) = await gateway.execute(
            _plan(
                ToolCall(
                    "stale",
                    "firmware_hardware_evidence",
                    {**args, "offset": 1, "snapshot": "0" * 64},
                )
            ),
            _context(),
        )
        assert stale.is_error and "changed" in stale.content
        (indirect,) = await gateway.execute(
            _plan(
                ToolCall(
                    "indirect",
                    "firmware_hardware_evidence",
                    {**args, "include_indirect": True},
                )
            ),
            _context(),
        )
        assert indirect.is_error and "include_indirect" in indirect.content
        artifact = image.directory / image.manifest["artifacts"][0]["path"]
        artifact.write_bytes(artifact.read_bytes() + b"x")
        (changed,) = await gateway.execute(
            _plan(ToolCall("changed", "firmware_hardware_evidence", args)), _context()
        )
        assert changed.is_error

    asyncio.run(exercise())


def _metrics(path: Path) -> list[dict[str, Any]]:
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return [record for record in records if record["stage"].startswith("gateway.")]


@pytest.mark.parametrize("changed_before", [True, False])
def test_project_details_refuse_stale_metadata_without_disclosure(changed_before: bool) -> None:
    calls: list[str] = []

    def details(section: str, offset: int, limit: int) -> dict[str, Any]:
        calls.append(section)
        return {"secret": "must not be disclosed"}

    gateway = ToolGateway(
        RecordingRequester(),
        ProtectionPolicy(),
        project_details=details,
        project_current=lambda: not changed_before and not calls,
    )
    plan = _plan(ToolCall("p", "project_details", {"section": "identity"}))
    with pytest.raises(GatewayError, match="project changed") as error:
        asyncio.run(gateway.execute(plan, _context()))
    assert error.value.results == ()
    assert calls == ([] if changed_before else ["identity"])


@pytest.mark.parametrize("changed_before", [True, False])
def test_linked_functions_refuse_changed_project_without_disclosure(changed_before: bool) -> None:
    calls: list[int] = []

    def functions(link_id: int, offset: int, limit: int) -> dict[str, Any]:
        calls.append(link_id)
        return {"secret": "must not be disclosed"}

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        return request.respond(approved=True)

    gateway = ToolGateway(
        RecordingRequester(),
        ProtectionPolicy(),
        approver=approve,
        project_firmware_functions=functions,
        project_current=lambda: not changed_before and not calls,
    )
    plan = _plan(ToolCall("p", "project_firmware_functions", {"link_id": 1}))
    with pytest.raises(GatewayError, match="project changed") as error:
        asyncio.run(gateway.execute(plan, _context()))
    assert error.value.results == ()
    assert calls == ([] if changed_before else [1])


@pytest.mark.parametrize("changed_before", [True, False])
def test_camelot_exchange_refuses_changed_project_without_disclosure(changed_before: bool) -> None:
    calls: list[tuple[int, str]] = []

    def exchange(link_id: int, task: str) -> dict[str, Any]:
        calls.append((link_id, task))
        return {"secret": "must not be disclosed"}

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        return request.respond(approved=True)

    gateway = ToolGateway(
        RecordingRequester(),
        ProtectionPolicy(),
        approver=approve,
        project_camelot_exchange=exchange,
        project_current=lambda: not changed_before and not calls,
    )
    plan = _plan(ToolCall("p", "project_camelot_exchange", {"link_id": 1, "task": "hello"}))
    with pytest.raises(GatewayError, match="project changed") as error:
        asyncio.run(gateway.execute(plan, _context()))
    assert error.value.results == ()
    assert calls == ([] if changed_before else [(1, "hello")])


def test_camelot_exchange_gateway_passes_explicit_task_after_approval() -> None:
    calls: list[tuple[int, str]] = []

    def exchange(link_id: int, task: str) -> dict[str, Any]:
        calls.append((link_id, task))
        return {"layout_task": task, "checks": {"starts_at_ram": False}}

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        assert not calls
        return request.respond(approved=True)

    gateway = ToolGateway(
        RecordingRequester(),
        ProtectionPolicy(),
        approver=approve,
        project_camelot_exchange=exchange,
        project_current=lambda: True,
    )
    (result,) = asyncio.run(
        gateway.execute(
            _plan(
                ToolCall("p", "project_camelot_exchange", {"link_id": 2, "task": "sample-c-app"})
            ),
            _context(),
        )
    )
    assert not result.is_error
    assert json.loads(result.content)["result"]["checks"]["starts_at_ram"] is False
    assert calls == [(2, "sample-c-app")]


def test_project_details_obey_local_policy_and_require_a_project() -> None:
    call = ToolCall("p", "project_details", {"section": "artifacts"})
    context = _context()
    plan = _plan(call)
    assert ProtectionPolicy().evaluate(plan, context).outcome is PolicyOutcome.ALLOW
    assert (
        ProtectionPolicy(denied_tools=("project_details",)).evaluate(plan, context).outcome
        is PolicyOutcome.DENY
    )
    mixed = _plan(call, ToolCall("m", "memory_read", {"address": 0x20000000, "length": 4}))
    assert ProtectionPolicy().evaluate(mixed, context).outcome is PolicyOutcome.REQUIRE_APPROVAL
    with pytest.raises(GatewayError, match="project metadata is unavailable"):
        asyncio.run(ToolGateway(RecordingRequester(), ProtectionPolicy()).execute(plan, context))
    with pytest.raises(ToolValidationError):
        asyncio.run(
            ToolGateway(RecordingRequester(), ProtectionPolicy()).execute(
                _plan(ToolCall("p", "project_details", {"section": "artifacts", "limit": 11})),
                context,
            )
        )
    with pytest.raises(ToolValidationError):
        asyncio.run(
            ToolGateway(RecordingRequester(), ProtectionPolicy()).execute(
                _plan(
                    ToolCall(
                        "p",
                        "project_details",
                        {"section": "threat_elements", "action": "set"},
                    )
                ),
                context,
            )
        )


@pytest.mark.parametrize(
    ("call", "internal"),
    [
        (ToolCall("r", "target_inspect", {"operation": "register_values"}), "register_values"),
        (
            ToolCall("c", "target_command", {"operation": "gdb", "command": "continue"}),
            "gdb_command",
        ),
    ],
)
def test_grouped_sensitive_operations_require_approval_and_obey_denials(
    call: ToolCall, internal: str
) -> None:
    requester = RecordingRequester()
    requests: list[ApprovalRequest] = []

    async def reject(request: ApprovalRequest) -> ApprovalResponse:
        requests.append(request)
        return request.respond(approved=False)

    context = _context()
    plan = _plan(call)
    assert ProtectionPolicy().evaluate(plan, context).outcome is PolicyOutcome.REQUIRE_APPROVAL
    assert (
        ProtectionPolicy(denied_tools=(internal,)).evaluate(plan, context).outcome
        is PolicyOutcome.DENY
    )
    with pytest.raises(GatewayError):
        asyncio.run(
            ToolGateway(requester, ProtectionPolicy(), approver=reject).execute(plan, context)
        )
    assert len(requests) == 1
    payload = json.loads(requests[0].payload_json)
    assert payload["plan"]["steps"][0]["call"]["name"] == internal
    expected_command = (
        "-data-list-register-values x" if internal == "register_values" else "gdb continue"
    )
    expected_method = "mi.execute" if internal == "register_values" else "command.execute"
    assert payload["rpc_calls"][0]["method"] == expected_method
    assert payload["rpc_calls"][0]["params"] == {"command": expected_command, "timeout": 30}
    assert not any(
        method in ("mi.execute", "command.execute") for method, _, _ in requester.requests
    )


def test_execution_records_each_stage_without_arguments_or_results(tmp_path: Path) -> None:
    """Approval wait, snapshot checks, dispatch and serialization are measured apart."""
    path = tmp_path / "metrics.jsonl"
    requester = RecordingRequester(response=_mi_result(output=["x" * MAX_RESULT_BYTES]))

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        return request.respond(approved=True)

    async def exercise() -> None:
        metrics = JsonlMetricsRecorder.open(path)
        gateway = ToolGateway(
            requester,
            RecordingPolicy(PolicyOutcome.REQUIRE_APPROVAL),
            approver=approve,
            metrics=metrics,
        )
        plan = _plan(
            ToolCall("read", "memory_read", {"address": 0x20000000, "length": 4}),
            ToolCall("cmd", "ocd_command", {"command": "reset halt"}),
        )
        await gateway.execute(plan, _context(), session="s-1", round_index=2)
        metrics.close()

    asyncio.run(exercise())
    records = _metrics(path)
    assert [record["stage"] for record in records] == [
        "gateway.validate",
        "gateway.policy",
        "gateway.approval",
        *["gateway.context", "gateway.policy", "gateway.call", "gateway.result"] * 2,
        "gateway.execute",
    ]
    assert all(record["session"] == "s-1" and record["round"] == 2 for record in records)
    assert all(record["status"] == "ok" for record in records)
    assert [r["attrs"]["phase"] for r in records if r["stage"] == "gateway.policy"] == [
        "initial",
        "recheck",
        "recheck",
    ]
    calls = [record["attrs"] for record in records if record["stage"] == "gateway.call"]
    assert calls[1] == {
        "kind": "rpc",
        "step": 1,
        "tool": "ocd_command",
        "method": "command.execute",
    }
    result = next(record["attrs"] for record in records if record["stage"] == "gateway.result")
    assert result["truncated"] is True and result["is_error"] is False
    total = records[-1]["attrs"]
    assert total["outcome"] == "require_approval" and total["steps"] == 2
    assert (total["results"], total["errors"]) == (2, 0)
    assert (total["context_fetches"], total["policy_checks"]) == (2, 3)
    assert total["approval_s"] >= 0 and total["result_bytes"] == 2 * result["result_bytes"]
    text = path.read_text(encoding="utf-8")
    assert "reset halt" not in text and "xxxx" not in text and str(0x20000000) not in text


def test_blocked_and_failed_executions_record_their_outcome(tmp_path: Path) -> None:
    path = tmp_path / "metrics.jsonl"

    async def exercise() -> None:
        metrics = JsonlMetricsRecorder.open(path)
        denied = ToolGateway(
            RecordingRequester(), RecordingPolicy(PolicyOutcome.DENY), metrics=metrics
        )
        with pytest.raises(GatewayError):
            await denied.execute(_plan(), _context())
        failing = ToolGateway(
            RecordingRequester(failure=RpcError(-1, "lost")), RecordingPolicy(), metrics=metrics
        )
        (result,) = await failing.execute(_plan(), _context())
        assert result.is_error
        metrics.close()

    asyncio.run(exercise())
    records = _metrics(path)
    blocked = [record for record in records if record["stage"] == "gateway.execute"][0]
    assert blocked["status"] == "error" and blocked["attrs"]["error"] == "GatewayError"
    assert blocked["attrs"]["outcome"] == "deny" and blocked["attrs"]["results"] == 0
    (call,) = [record for record in records if record["stage"] == "gateway.call"]
    assert call["status"] == "error" and call["attrs"]["error"] == "RpcError"
    failed = records[-1]
    assert failed["stage"] == "gateway.execute" and failed["status"] == "ok"
    assert (failed["attrs"]["results"], failed["attrs"]["errors"]) == (1, 1)


def test_allow_routes_through_real_rpc_and_replaces_model_effect_claims() -> None:
    """Whole-plan policy sees local effects and exact normalized arguments before dispatch."""
    policy = RecordingPolicy()

    async def exercise() -> None:
        async with FakeRpcServer(
            {
                "target.context": _snapshot(),
                "mi.execute": _mi_result(),
                "command.execute": _mi_result(),
                "svd.peripherals": {"loaded": False, "peripherals": []},
            }
        ) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            try:
                results = await ToolGateway(client, policy).execute(
                    _plan(
                        ToolCall("read", "memory_read", {"address": 0, "length": 16, "timeout": 2}),
                        ToolCall("svd", "svd_peripherals", {}),
                        ToolCall("cmd", "ocd_command", {"command": "reset halt"}),
                    ),
                    _context(),
                )
                assert [result.call_id for result in results] == ["read", "svd", "cmd"]
                assert not any(result.is_error for result in results)
                assert json.loads(results[0].content) == {
                    "result": _mi_result(),
                    "words_32": {"unavailable_reason": "unrecognized memory result"},
                    "truncated": False,
                }
                assert server.requests == [
                    ("target.context", {"timeout": 30.0}),
                    ("mi.execute", {"command": "-data-read-memory-bytes 0x0 16", "timeout": 2}),
                    ("target.context", {"timeout": 30.0}),
                    ("svd.peripherals", {"timeout": 30}),
                    ("target.context", {"timeout": 30.0}),
                    ("command.execute", {"command": "monitor reset halt", "timeout": 30}),
                ]
            finally:
                await client.close()

    asyncio.run(exercise())
    assert len(policy.plans) == 4
    assert all(plan == policy.plans[0] for plan in policy.plans)
    assert [step.effects for step in policy.plans[0].steps] == [
        (ActionEffect.READ_MEMORY,),
        (ActionEffect.OBSERVE,),
        (ActionEffect.UNKNOWN,),
    ]
    assert policy.plans[0].steps[2].call.arguments == {"command": "reset halt", "timeout": 30}


def test_svd_peripheral_filter_runs_before_result_truncation() -> None:
    peripherals = [
        {"name": f"OTHER{i}", "description": "x" * 500, "registers": []} for i in range(150)
    ]
    rcc = {"name": "RCC", "base_address": 0x46020C00, "registers": [{"name": "RCC_CR"}]}
    response = {"loaded": True, "device": "STM32U5A5", "peripherals": peripherals + [rcc]}
    assert len(json.dumps(response)) > MAX_RESULT_BYTES
    requester = RecordingRequester(response=response)
    policy = RecordingPolicy()

    async def exercise() -> None:
        (result,) = await ToolGateway(requester, policy).execute(
            _plan(ToolCall("svd", "svd_peripherals", {"peripheral": "rcc"})), _context()
        )
        assert not result.is_error
        assert json.loads(result.content) == {
            "result": {"loaded": True, "device": "STM32U5A5", "peripherals": [rcc]},
            "truncated": False,
        }
        assert requester.requests[-1][1] == {"timeout": 30}
        assert policy.plans[0].steps[0].call.arguments["peripheral"] == "rcc"

    asyncio.run(exercise())


def test_svd_peripheral_names_can_be_listed_without_register_details() -> None:
    response = {
        "loaded": True,
        "device": "STM32U5A5",
        "peripherals": [{"name": "RCC", "base_address": 123, "registers": [{"name": "CR"}]}],
    }

    async def exercise() -> None:
        requester = RecordingRequester(response=response)
        (result,) = await ToolGateway(requester, RecordingPolicy()).execute(
            _plan(ToolCall("svd", "svd_peripherals", {"peripheral": "*"})), _context()
        )
        assert not result.is_error
        assert json.loads(result.content)["result"]["peripherals"] == [
            {"name": "RCC", "base_address": 123, "register_count": 1}
        ]

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("response", "message"),
    [
        ({"loaded": False, "device": None, "peripherals": []}, "no SVD"),
        ({"loaded": 1, "device": "test", "peripherals": []}, "malformed"),
        ({"loaded": True, "device": "test", "peripherals": []}, "not found"),
        ({"loaded": True, "device": "test", "peripherals": [{"name": None}]}, "malformed"),
    ],
)
def test_svd_peripheral_filter_reports_missing_or_invalid_data(
    response: dict[str, Any], message: str
) -> None:
    async def exercise() -> None:
        requester = RecordingRequester(response=response)
        (result,) = await ToolGateway(requester, RecordingPolicy()).execute(
            _plan(ToolCall("svd", "svd_peripherals", {"peripheral": "RCC"})), _context()
        )
        assert result.is_error
        assert message in json.loads(result.content)["error"]

    asyncio.run(exercise())


@pytest.mark.parametrize("outcome", [None, PolicyOutcome.DENY, PolicyOutcome.REQUIRE_APPROVAL])
def test_missing_policy_denial_and_required_approval_block_all_rpc(
    outcome: PolicyOutcome | None,
) -> None:
    """No permissive fallback or approved=True flag can bypass local policy."""
    requester = RecordingRequester()
    policy = None if outcome is None else RecordingPolicy(outcome)
    with pytest.raises(GatewayError, match="disabled|blocked"):
        asyncio.run(ToolGateway(requester, policy).execute(_plan(), _context()))
    assert requester.requests == []


@pytest.mark.parametrize("grouped", [False, True])
def test_entire_plan_is_validated_before_policy_or_transport(grouped: bool) -> None:
    """A later invalid proposal prevents even earlier valid actions from running."""
    requester = RecordingRequester()
    policy = RecordingPolicy()
    plan = _plan(
        (
            ToolCall("ok", "target_observe", {"operation": "core"})
            if grouped
            else ToolCall("ok", "target_core", {})
        ),
        (
            ToolCall("bad", "target_inspect", {"operation": "peripheral"})
            if grouped
            else ToolCall("bad", "memory_read", {"address": 0, "length": 4097})
        ),
    )
    with pytest.raises(ToolValidationError):
        asyncio.run(ToolGateway(requester, policy).execute(plan, _context()))
    assert requester.requests == []
    assert policy.plans == []
    with pytest.raises(GatewayError, match="supplied target"):
        asyncio.run(
            ToolGateway(requester, policy).execute(
                replace(_plan(), target_context_id="other"), _context()
            )
        )
    assert requester.requests == []


def test_prepared_plan_views_are_detached_and_use_local_effects() -> None:
    call = ToolCall("command", "target_command", {"operation": "gdb", "command": "continue"})
    prepared = _prepare_plan(_plan(call), ToolCatalogue())
    call.arguments["command"] = "quit"
    first = prepared.normalized()
    assert first.steps[0].call.name == "gdb_command"
    assert first.steps[0].effects == (ActionEffect.UNKNOWN,)
    first.steps[0].call.arguments["command"] = "quit"
    assert prepared.normalized().steps[0].call.arguments["command"] == "continue"
    assert json.loads(prepared.calls[0].params_json)["command"] == "gdb continue"


@pytest.mark.parametrize(
    ("call", "method"),
    [
        (ToolCall("change", "target_select_core", {"core": 0}), "target.select_core"),
        (
            ToolCall("change", "target_command", {"operation": "gdb", "command": "continue"}),
            "command.execute",
        ),
        (
            ToolCall("change", "target_command", {"operation": "ocd", "command": "reset halt"}),
            "command.execute",
        ),
        (
            ToolCall("change", "target_command", {"operation": "mi", "command": "-exec-continue"}),
            "mi.execute",
        ),
        (
            ToolCall("change", "target_command", {"operation": "toolkit", "command": "help"}),
            "command.execute",
        ),
    ],
)
def test_potential_target_change_stops_chain_even_if_snapshot_is_unchanged(
    call: ToolCall, method: str
) -> None:
    requester = RecordingRequester()
    policy = RecordingPolicy()
    plan = _plan(call, ToolCall("next", "target_status", {}))
    with pytest.raises(GatewayError, match="fresh plan") as failure:
        asyncio.run(ToolGateway(requester, policy).execute(plan, _context()))
    assert [result.call_id for result in failure.value.results] == ["change"]
    assert [method for method, _, _ in requester.requests] == [
        "target.context",
        method,
        "target.context",
    ]
    assert len(policy.plans) == 2


def test_replanned_sensitive_operation_requires_fresh_approval() -> None:
    async def exercise() -> None:
        requester = RecordingRequester()
        approvals: list[ApprovalRequest] = []

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            approvals.append(request)
            return request.respond(approved=True)

        gateway = ToolGateway(requester, ProtectionPolicy(), approver=approve)
        change = ToolCall("select", "target_select_core", {"core": 0})
        read = ToolCall("registers", "register_values", {})
        with pytest.raises(GatewayError, match="fresh plan") as failure:
            await gateway.execute(_plan(change, read), _context())
        assert [result.call_id for result in failure.value.results] == ["select"]
        assert not any(method == "mi.execute" for method, _, _ in requester.requests)
        (result,) = await gateway.execute(_plan(read), _context())
        assert not result.is_error
        assert len(approvals) == 2 and approvals[0].request_id != approvals[1].request_id
        assert [method for method, _, _ in requester.requests].count("mi.execute") == 1

    asyncio.run(exercise())


@pytest.mark.parametrize("change", ["id", "facts"])
def test_live_context_mismatch_blocks_dispatch(change: str) -> None:
    """Matching IDs alone are insufficient when the supplied facts differ."""
    live = (
        replace(_context(), context_id="other")
        if change == "id"
        else replace(_context(), mcu=ContextFact("another MCU", "configuration"))
    )

    async def exercise() -> None:
        async with FakeRpcServer({"target.context": _snapshot(live)}) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            try:
                with pytest.raises(GatewayError, match="context changed") as error:
                    await ToolGateway(client, RecordingPolicy()).execute(_plan(), _context())
                assert error.value.results == ()
                assert server.requests == [("target.context", {"timeout": 30.0})]
            finally:
                await client.close()

    asyncio.run(exercise())


def test_context_change_mid_chain_preserves_results_and_stops_before_next_action() -> None:
    """A core switch or another client changing context requires a new plan."""
    count = 0

    def context_response(params: dict[str, Any]) -> dict[str, Any]:
        nonlocal count
        count += 1
        return _snapshot() if count == 1 else _snapshot(replace(_context(), context_id="new"))

    async def exercise() -> None:
        async with FakeRpcServer(
            {
                "target.context": context_response,
                "target.select_core": {"core": {"id": 1}},
            }
        ) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            try:
                with pytest.raises(GatewayError, match="context changed") as error:
                    await ToolGateway(client, RecordingPolicy()).execute(
                        _plan(
                            ToolCall("select", "target_select_core", {"core": 1}),
                            ToolCall("read", "memory_read", {"address": 0, "length": 4}),
                        ),
                        _context(),
                    )
                assert [result.call_id for result in error.value.results] == ["select"]
                assert [method for method, _ in server.requests] == [
                    "target.context",
                    "target.select_core",
                    "target.context",
                ]
            finally:
                await client.close()

    asyncio.run(exercise())


@pytest.mark.parametrize("response", [{}, RpcFailure(-32000, "lost connection")])
def test_context_collection_failure_never_dispatches_a_tool(response: Any) -> None:
    """A failed or malformed snapshot does not inherit the previous context."""

    async def exercise() -> None:
        async with FakeRpcServer({"target.context": response}) as server:
            client = JsonRpcClient(server.url)
            await client.connect()
            try:
                with pytest.raises(GatewayError, match="cannot verify"):
                    await ToolGateway(client, RecordingPolicy()).execute(_plan(), _context())
                assert len(server.requests) == 1
            finally:
                await client.close()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "failure",
    [
        RpcError(-32000, "GDB failed"),
        TimeoutError("deadline"),
        ConnectionError("disconnected"),
    ],
)
def test_failed_operation_is_uncertain_stops_the_chain_and_is_not_retried(
    failure: Exception,
) -> None:
    """Even a read can have side effects, so no transport failure is retried."""
    requester = RecordingRequester(failure=failure)
    results = asyncio.run(
        ToolGateway(requester, RecordingPolicy()).execute(
            _plan(
                ToolCall("first", "memory_read", {"address": 0, "length": 1}),
                ToolCall("second", "memory_read", {"address": 1, "length": 1}),
            ),
            _context(),
        )
    )
    assert len(results) == 1 and results[0].is_error
    assert results[0].call_id == "first"
    assert json.loads(results[0].content)["outcome"] == "unknown"
    assert [method for method, _, _ in requester.requests] == ["target.context", "mi.execute"]


@pytest.mark.parametrize(
    "response",
    [
        [],
        {"class": "done"},
        _mi_result(output="not an array"),
        _mi_result(record=7),
        _mi_result(output=[3]),
        _mi_result(extra=float("nan")),
        _mi_result(extra=object()),
        _mi_result(**{"class": "error", "record": 'error,msg="unreadable"'}),
    ],
)
def test_malformed_and_mi_error_results_are_not_success(response: object) -> None:
    """An object-shaped GDB failure is still a failure, not a successful observation."""
    requester = RecordingRequester(response=response)
    results = asyncio.run(ToolGateway(requester, RecordingPolicy()).execute(_plan(), _context()))
    assert len(results) == 1
    assert results[0].is_error


@pytest.mark.parametrize("text", ["x", '"\\', "\U0001f600"])
def test_output_and_error_content_are_bounded_in_encoded_bytes(text: str) -> None:
    """Truncation preserves valid JSON and the exact byte ceiling, even for escaped Unicode."""
    large = text * MAX_RESULT_BYTES
    requester = RecordingRequester(response=_mi_result(output=[large]))
    result = asyncio.run(ToolGateway(requester, RecordingPolicy()).execute(_plan(), _context()))[0]
    envelope = json.loads(result.content)
    assert not result.is_error
    assert envelope["truncated"] is True
    assert envelope["original_bytes"] > MAX_RESULT_BYTES
    assert len(result.content.encode("utf-8")) <= MAX_RESULT_BYTES
    requester = RecordingRequester(failure=RpcError(-32000, large))
    error = asyncio.run(ToolGateway(requester, RecordingPolicy()).execute(_plan(), _context()))[0]
    assert error.is_error
    assert json.loads(error.content)["truncated"] is True
    assert len(error.content.encode("utf-8")) <= MAX_RESULT_BYTES


@pytest.mark.parametrize("extra_byte", [0, 1])
def test_result_limit_is_applied_to_the_complete_json_envelope(extra_byte: int) -> None:
    """Exactly 64 KiB is retained; one additional byte triggers explicit truncation."""
    base = json.dumps(
        {
            "result": _mi_result(output=[""]),
            "truncated": False,
            "words_32": {"unavailable_reason": "unrecognized memory result"},
        }
    )
    text = "x" * (MAX_RESULT_BYTES - len(base) + extra_byte)
    requester = RecordingRequester(response=_mi_result(output=[text]))
    result = asyncio.run(ToolGateway(requester, RecordingPolicy()).execute(_plan(), _context()))[0]
    envelope = json.loads(result.content)
    assert envelope["truncated"] is bool(extra_byte)
    assert len(result.content.encode("utf-8")) <= MAX_RESULT_BYTES
    if not extra_byte:
        assert len(result.content.encode("utf-8")) == MAX_RESULT_BYTES
        assert envelope["result"]["output"] == [text]


def test_mutation_after_validation_does_not_change_dispatch() -> None:
    """While awaiting the live context, original proposal data is no longer authoritative."""
    call = ToolCall("read", "memory_read", {"address": 0, "length": 4})

    class MutatingRequester(RecordingRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "target.context":
                call.arguments["address"] = 100
            return await super().request(method, params, timeout)

    requester = MutatingRequester()
    asyncio.run(ToolGateway(requester, RecordingPolicy()).execute(_plan(call), _context()))
    assert requester.requests[1] == (
        "mi.execute",
        {"command": "-data-read-memory-bytes 0x0 4", "timeout": 30},
        35.0,
    )


@pytest.mark.parametrize("approved", [False, True])
def test_hex_memory_address_is_normalized_before_approval_and_dispatch(approved: bool) -> None:
    requester = RecordingRequester()

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        payload = json.loads(request.payload_json)
        assert payload["plan"]["steps"][0]["call"]["arguments"]["address"] == 0x08000000
        assert not any(method == "mi.execute" for method, _, _ in requester.requests)
        return request.respond(approved=approved)

    async def exercise() -> None:
        gateway = ToolGateway(requester, ProtectionPolicy(), approver=approve)
        plan = _plan(ToolCall("read", "memory_read", {"address": "0x08000000", "length": 4}))
        if not approved:
            with pytest.raises(GatewayError):
                await gateway.execute(plan, _context())
            assert not any(method == "mi.execute" for method, _, _ in requester.requests)
            return
        (result,) = await gateway.execute(plan, _context())
        assert not result.is_error
        assert requester.requests[-1][1]["command"] == "-data-read-memory-bytes 0x8000000 4"

    asyncio.run(exercise())


@pytest.mark.parametrize("approved", [False, True])
def test_analyze_address_requires_approval_before_rpc(approved: bool) -> None:
    report = {
        "address": "0x8000000",
        "instruction": {"available": True, "assembly": "nop", "bytes": "00bf"},
        "observed_bytes": {"available": True, "bytes": "00bf"},
    }
    requester = RecordingRequester(response=report)

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        payload = json.loads(request.payload_json)
        invocation = payload["rpc_calls"][0]
        assert invocation["method"] == "analyze.address"
        assert invocation["params"]["address"] == 0x08000000
        assert "16 bytes" in " ".join(payload["policy"]["reasons"])
        assert not any(method == "analyze.address" for method, _, _ in requester.requests)
        return request.respond(approved=approved)

    async def exercise() -> None:
        gateway = ToolGateway(requester, ProtectionPolicy(), approver=approve)
        plan = _plan(ToolCall("address", "analyze_address", {"address": "0x08000000"}))
        if not approved:
            with pytest.raises(GatewayError):
                await gateway.execute(plan, _context())
            assert not any(method == "analyze.address" for method, _, _ in requester.requests)
            return
        (result,) = await gateway.execute(plan, _context())
        assert json.loads(result.content)["result"] == report
        assert requester.requests[-1] == (
            "analyze.address",
            {"address": 0x08000000, "timeout": 30},
            35.0,
        )

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("record", "length", "expected"),
    [
        (
            'done,memory=[{begin="0x08000000",offset="0x0",end="0x08000008",'
            'contents="18180020f90f0008"}]',
            8,
            {
                "start_address": "0x8000000",
                "little_endian": ["0x20001818", "0x08000ff9"],
                "big_endian": ["0x18180020", "0xf90f0008"],
                "trailing_bytes": "",
            },
        ),
        (
            'done,memory=[{begin="0x08000000",offset="0x0",end="0x08000005",'
            'contents="0102030405"}]',
            5,
            {
                "start_address": "0x8000000",
                "little_endian": ["0x04030201"],
                "big_endian": ["0x01020304"],
                "trailing_bytes": "05",
            },
        ),
        (
            'done,memory=[{begin="0x08000000",offset="0x0",end="0x08000002",'
            'contents="0102"},{begin="0x08000002",offset="0x2",end="0x08000004",'
            'contents="0304"}]',
            4,
            {
                "start_address": "0x8000000",
                "little_endian": ["0x04030201"],
                "big_endian": ["0x01020304"],
                "trailing_bytes": "",
            },
        ),
        (
            'done,memory=[{begin="0x08000001",offset="0x1",end="0x08000005",'
            'contents="01020304"}]',
            4,
            {"unavailable_reason": "memory result does not cover the requested range"},
        ),
        (
            'done,memory=[{begin="0x08000000",offset="0x0",end="0x08000004",'
            'contents="0102030z"}]',
            4,
            {"unavailable_reason": "unrecognized memory result"},
        ),
        (
            'done,memory=[{begin="0x08000000",offset="0x0",end="0x08000003",' 'contents="010203"}]',
            4,
            {"unavailable_reason": "memory result does not cover the requested range"},
        ),
    ],
)
def test_memory_words_preserve_raw_result_and_never_assume_endianness(
    record: str, length: int, expected: dict[str, Any]
) -> None:
    response = _mi_result(record=record)
    requester = RecordingRequester(response=response)

    async def exercise() -> None:
        plan = _plan(ToolCall("read", "memory_read", {"address": 0x08000000, "length": length}))
        (result,) = await ToolGateway(requester, RecordingPolicy()).execute(plan, _context())
        assert not result.is_error
        envelope = json.loads(result.content)
        assert envelope["result"]["record"] == record
        assert envelope["words_32"] == expected

    asyncio.run(exercise())


def test_maximum_memory_read_keeps_all_words_without_truncation() -> None:
    record = (
        'done,memory=[{begin="0x08000000",offset="0x0",end="0x08001000",contents="'
        + "01020304" * 1024
        + '"}]'
    )
    requester = RecordingRequester(response=_mi_result(record=record))

    async def exercise() -> None:
        plan = _plan(ToolCall("read", "memory_read", {"address": 0x08000000, "length": 4096}))
        (result,) = await ToolGateway(requester, RecordingPolicy()).execute(plan, _context())
        envelope = json.loads(result.content)
        assert not result.is_error and not envelope["truncated"]
        assert envelope["result"]["record"] == record
        assert envelope["words_32"]["little_endian"] == ["0x04030201"] * 1024
        assert envelope["words_32"]["big_endian"] == ["0x01020304"] * 1024
        assert len(result.content.encode("utf-8")) <= MAX_RESULT_BYTES

    asyncio.run(exercise())


@pytest.mark.parametrize("block_on", ["target.context", "mi.execute"])
def test_cancellation_releases_the_gateway_and_does_not_retry(block_on: str) -> None:
    """Cancellation remains an asyncio cancellation and identifies possibly in-flight work."""

    async def exercise() -> None:
        requester = RecordingRequester()
        requester.block_on = block_on
        gateway = ToolGateway(requester, RecordingPolicy())
        task = asyncio.create_task(gateway.execute(_plan(), _context()))
        await asyncio.wait_for(requester.started.wait(), 1)
        task.cancel()
        with pytest.raises(GatewayCancelledError) as error:
            await task
        assert error.value.results == ()
        assert error.value.pending_call_id == ("read" if block_on == "mi.execute" else None)
        requester.block_on = None
        results = await gateway.execute(_plan(), _context())
        assert len(results) == 1 and not results[0].is_error

    asyncio.run(exercise())


def test_cancellation_retains_previous_observations_and_identifies_pending_call() -> None:
    """A partially executed plan is not represented as an empty cancelled turn."""

    class AfterFirstRequester(RecordingRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "mi.execute" and any(
                previous == "mi.execute" for previous, _, _ in self.requests
            ):
                self.block_on = "mi.execute"
            return await super().request(method, params, timeout)

    async def exercise() -> None:
        requester = AfterFirstRequester()
        gateway = ToolGateway(requester, RecordingPolicy())
        plan = _plan(
            ToolCall("first", "memory_read", {"address": 0, "length": 1}),
            ToolCall("second", "memory_read", {"address": 1, "length": 1}),
        )
        task = asyncio.create_task(gateway.execute(plan, _context()))
        await asyncio.wait_for(requester.started.wait(), 1)
        task.cancel()
        with pytest.raises(GatewayCancelledError) as error:
            await task
        assert [result.call_id for result in error.value.results] == ["first"]
        assert error.value.pending_call_id == "second"
        assert len(requester.requests) == 4

    asyncio.run(exercise())


def test_concurrent_plans_do_not_interleave_in_one_gateway() -> None:
    """The per-gateway lock serializes complete plans, not just individual RPC calls."""

    class YieldingRequester(RecordingRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            await asyncio.sleep(0)
            return await super().request(method, params, timeout)

    async def exercise() -> None:
        requester = YieldingRequester()
        gateway = ToolGateway(requester, RecordingPolicy())
        plans = [
            _plan(
                *(
                    ToolCall(
                        f"{prefix}-{i}",
                        "memory_read",
                        {"address": offset + i, "length": 1},
                    )
                    for i in range(2)
                )
            )
            for prefix, offset in (("a", 0), ("b", 2))
        ]
        results = await asyncio.gather(*(gateway.execute(plan, _context()) for plan in plans))
        assert [len(result) for result in results] == [2, 2]
        assert [
            params["command"] for method, params, _ in requester.requests if method == "mi.execute"
        ] == [
            "-data-read-memory-bytes 0x0 1",
            "-data-read-memory-bytes 0x1 1",
            "-data-read-memory-bytes 0x2 1",
            "-data-read-memory-bytes 0x3 1",
        ]

    asyncio.run(exercise())


@pytest.mark.parametrize("outcome", ["success", "failure", "cancel"])
def test_target_change_invalidates_plans_waiting_on_the_same_gateway(outcome: str) -> None:
    class BlockingRequester(RecordingRequester):
        def __init__(self) -> None:
            super().__init__()
            self.release = asyncio.Event()

        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "command.execute":
                self.started.set()
                await self.release.wait()
            return await super().request(method, params, timeout)

    async def exercise() -> None:
        requester = BlockingRequester()
        gateway = ToolGateway(requester, RecordingPolicy())
        first = asyncio.create_task(
            gateway.execute(
                _plan(ToolCall("cmd", "gdb_command", {"command": "continue"})), _context()
            )
        )
        await asyncio.wait_for(requester.started.wait(), 1)
        waiting = asyncio.create_task(
            gateway.execute(_plan(ToolCall("status", "target_status", {})), _context())
        )
        await asyncio.sleep(0)
        if outcome == "cancel":
            first.cancel()
            with pytest.raises(GatewayCancelledError):
                await first
        else:
            if outcome == "failure":
                requester.failure = RpcError(-32000, "connection lost")
            requester.release.set()
            assert (await first)[0].is_error is (outcome == "failure")
        with pytest.raises(GatewayError, match="while the plan was waiting"):
            await waiting
        assert not any(method == "target.status" for method, _, _ in requester.requests)
        requester.failure = None
        (result,) = await gateway.execute(_plan(ToolCall("new", "target_status", {})), _context())
        assert not result.is_error

    asyncio.run(exercise())
