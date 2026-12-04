# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Composite inspection retains the gateway's per-operation protections."""

import asyncio
from collections.abc import Mapping
import json
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from silicore_dashboard.llm.approval import (
    ApprovalRequest,
    ApprovalResponse,
    create_approval_request,
)
from silicore_dashboard.llm.contracts import ToolCall
from silicore_dashboard.llm.contracts import PolicyOutcome
from silicore_dashboard.llm.confidentiality import Redactor
from silicore_dashboard.llm.gateway import (
    GatewayCancelledError,
    GatewayError,
    MAX_RESULT_BYTES,
    ToolGateway,
)
from silicore_dashboard.llm.policy import ProtectionPolicy
from silicore_dashboard.llm.tools import ToolCatalogue, ToolValidationError
from silicore_dashboard.rpc import RpcError
from test_llm_gateway import RecordingRequester, _context, _mi_result, _plan
from test_llm_orchestrator import FakeSession, Harness, _answer, _tools
from silicore_dashboard.llm.provider import ToolResults


def _core(**arguments: Any) -> ToolCall:
    return ToolCall("core", "target_inspect", {"operation": "core", **arguments})


def test_core_schema_and_policy_match_the_internal_operations() -> None:
    catalogue = ToolCatalogue()
    schema = next(
        tool.input_schema
        for tool in catalogue.definitions(black_box=True)
        if tool.name == "target_inspect"
    )
    validator = Draft202012Validator(schema)
    assert validator.is_valid({"operation": "core", "include_register_values": True})
    assert not validator.is_valid({"operation": "register_names", "include_register_values": True})
    assert not validator.is_valid({"operation": "core", "include_register_values": 1})
    assert (
        ProtectionPolicy().evaluate(_plan(_core(include_register_values=True)), _context()).outcome
        is PolicyOutcome.REQUIRE_APPROVAL
    )
    with pytest.raises(ToolValidationError):
        catalogue.prepare(_core(include_register_names=1))
    with pytest.raises(ToolValidationError):
        catalogue.prepare(
            ToolCall("bad", "target_inspect", {"operation": "core", "peripheral": "RCC"})
        )


def test_direct_assessment_and_approval_describe_the_same_internal_calls() -> None:
    plan = _plan(_core(include_register_values=True))
    policy = ProtectionPolicy()
    assessment = policy.assess(plan, _context())
    payload = json.loads(
        create_approval_request(plan, _context(), assessment.decision).payload_json
    )
    assert [action.call_id for action in assessment.actions] == [
        call["call_id"] for call in payload["rpc_calls"]
    ]
    assert [action.tool_name for action in assessment.actions] == [
        "target_core",
        "register_names",
        "register_values",
    ]


def test_composite_results_preserve_model_ids_and_mixed_plan_order() -> None:
    async def exercise() -> None:
        requester = RecordingRequester()
        plan = _plan(
            ToolCall("before", "target_status", {}),
            _core(include_register_names=False),
            ToolCall("after", "target_status", {}),
        )
        results = await ToolGateway(requester, ProtectionPolicy()).execute(plan, _context())
        assert [result.call_id for result in results] == ["before", "core", "after"]
        assert not any(result.is_error for result in results)

    asyncio.run(exercise())


def test_orchestrator_returns_one_result_for_the_proposed_composite() -> None:
    async def exercise() -> None:
        session = FakeSession(_tools(_core()), _answer())
        harness = Harness(session)
        harness.client.responses["mi.execute"] = _mi_result()
        outcome = await harness.agent.submit("Inspect the selected core")
        assert outcome.reason == "completed" and outcome.tool_calls == 1
        feedback = session.inputs[1]
        assert isinstance(feedback, ToolResults) and len(feedback.results) == 1
        result = feedback.results[0]
        assert result.call_id == "core" and not result.is_error
        assert [entry["tool"] for entry in json.loads(result.content)["result"]["operations"]] == [
            "target_core",
            "register_names",
        ]

    asyncio.run(exercise())


def test_masked_core_result_remains_within_disclosure_limit() -> None:
    async def exercise() -> None:
        session = FakeSession(_tools(_core()), _answer())
        harness = Harness(session, redactor=Redactor.with_patterns(["z"], defaults=False))
        harness.client.responses["target.core"] = {"name": "z" * 3500}
        harness.client.responses["mi.execute"] = _mi_result(output=["z" * 3500])
        assert (await harness.agent.submit("Inspect the core")).reason == "completed"
        feedback = session.inputs[1]
        assert isinstance(feedback, ToolResults)
        (result,) = feedback.results
        data = json.loads(result.content)
        assert len(result.content.encode("utf-8")) <= MAX_RESULT_BYTES
        assert not result.is_error and data["result"]["complete"]
        assert data["truncated"] is True
        assert any(item.get("observation_omitted") for item in data["result"]["operations"])

    asyncio.run(exercise())


def test_invalid_mixed_plan_does_not_dispatch_any_composite_child() -> None:
    async def exercise() -> None:
        requester = RecordingRequester()
        gateway = ToolGateway(requester, ProtectionPolicy())
        with pytest.raises(ToolValidationError):
            await gateway.execute(
                _plan(_core(), ToolCall("bad", "memory_read", {"address": 0, "length": 4097})),
                _context(),
            )
        assert requester.requests == []

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        ({}, ["target.core", "mi.execute"]),
        ({"include_register_names": False}, ["target.core"]),
        ({"include_register_values": True}, ["target.core", "mi.execute", "mi.execute"]),
    ],
)
def test_core_operations_are_bounded_explicit_and_correlated(
    arguments: dict[str, Any], expected: list[str]
) -> None:
    async def exercise() -> None:
        requester = RecordingRequester()
        approvals: list[ApprovalRequest] = []

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            approvals.append(request)
            return request.respond(approved=True)

        (result,) = await ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
            _plan(_core(**arguments)), _context()
        )
        assert result.call_id == "core" and not result.is_error
        data = json.loads(result.content)
        assert data["result"]["complete"] is True
        assert len(data["result"]["operations"]) == len(expected)
        assert [
            method for method, _, _ in requester.requests if method != "target.context"
        ] == expected
        assert len(approvals) == int(arguments.get("include_register_values", False))
        if approvals:
            payload = json.loads(approvals[0].payload_json)
            assert [call["method"] for call in payload["rpc_calls"]] == expected
            assert payload["rpc_calls"][-1]["params"]["command"] == "-data-list-register-values x"

    asyncio.run(exercise())


@pytest.mark.parametrize("denied", ["target_core", "register_names", "register_values"])
def test_core_obeys_internal_tool_denials_before_any_dispatch(denied: str) -> None:
    async def exercise() -> None:
        requester = RecordingRequester()
        policy = ProtectionPolicy(denied_tools=(denied,))
        plan = _plan(_core(include_register_values=True))
        assert policy.evaluate(plan, _context()).outcome is PolicyOutcome.DENY
        gateway = ToolGateway(requester, policy)
        with pytest.raises(GatewayError, match="blocked"):
            await gateway.execute(plan, _context())
        assert requester.requests == []

    asyncio.run(exercise())


def test_core_rejecting_approval_prevents_all_operations() -> None:
    async def exercise() -> None:
        requester = RecordingRequester()

        async def reject(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=False)

        gateway = ToolGateway(requester, ProtectionPolicy(), approver=reject)
        with pytest.raises(GatewayError, match="rejected"):
            await gateway.execute(_plan(_core(include_register_values=True)), _context())
        assert requester.requests == []

    asyncio.run(exercise())


def test_core_failure_preserves_completed_operations_and_stops() -> None:
    class FailingRequester(RecordingRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "mi.execute":
                raise RpcError(-32000, "unavailable")
            return await super().request(method, params, timeout)

    async def exercise() -> None:
        requester = FailingRequester()
        (result,) = await ToolGateway(requester, ProtectionPolicy()).execute(
            _plan(_core()), _context()
        )
        data = json.loads(result.content)
        assert result.call_id == "core" and result.is_error
        assert data["result"]["complete"] is False
        assert [item["tool"] for item in data["result"]["operations"]] == [
            "target_core",
            "register_names",
        ]
        assert data["result"]["operations"][-1]["is_error"]

    asyncio.run(exercise())


def test_core_context_failure_reports_partial_observation_and_interruption() -> None:
    class ContextFailure(RecordingRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "target.context" and any(
                previous == "target.core" for previous, _, _ in self.requests
            ):
                raise RpcError(-32000, "connection lost")
            return await super().request(method, params, timeout)

    async def exercise() -> None:
        requester = ContextFailure()
        with pytest.raises(GatewayError, match="cannot verify") as failure:
            await ToolGateway(requester, ProtectionPolicy()).execute(_plan(_core()), _context())
        (partial,) = failure.value.results
        assert partial.call_id == "core" and partial.is_error
        result = json.loads(partial.content)["result"]
        assert result["complete"] is False
        assert "cannot verify" in result["interruption"]
        assert [item["tool"] for item in result["operations"]] == ["target_core"]

    asyncio.run(exercise())


def test_core_cancellation_preserves_partial_result_and_parent_id() -> None:
    async def exercise() -> None:
        requester = RecordingRequester()
        requester.block_on = "mi.execute"
        task = asyncio.create_task(
            ToolGateway(requester, ProtectionPolicy()).execute(_plan(_core()), _context())
        )
        await asyncio.wait_for(requester.started.wait(), 1)
        task.cancel()
        with pytest.raises(GatewayCancelledError) as failure:
            await task
        assert failure.value.pending_call_id == "core"
        assert len(failure.value.results) == 1
        partial = failure.value.results[0]
        assert partial.call_id == "core" and partial.is_error
        data = json.loads(partial.content)["result"]
        assert data["complete"] is False and "cancelled" in data["interruption"]

    asyncio.run(exercise())


def test_core_result_limit_preserves_operation_metadata() -> None:
    async def exercise() -> None:
        requester = RecordingRequester(response=_mi_result(output=["x" * 40000]))

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        (result,) = await ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
            _plan(_core(include_register_values=True)), _context()
        )
        data = json.loads(result.content)
        assert len(result.content.encode("ascii")) <= MAX_RESULT_BYTES
        assert data["truncated"] is True and not result.is_error
        assert [item["tool"] for item in data["result"]["operations"]] == [
            "target_core",
            "register_names",
            "register_values",
        ]
        assert any(item.get("observation_omitted") for item in data["result"]["operations"])

    asyncio.run(exercise())
