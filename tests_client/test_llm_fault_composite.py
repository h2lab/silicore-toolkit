# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Fault inspection requires approval for its complete explicit capture."""

import asyncio
from collections.abc import Mapping
from dataclasses import replace
import json
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from silicore_dashboard.llm.approval import (
    ApprovalRequest,
    ApprovalResponse,
    create_approval_request,
)
from silicore_dashboard.llm.contracts import (
    ActionPlan,
    ContextFact,
    MemoryRegion,
    PolicyDecision,
    PolicyOutcome,
    TargetContext,
    ToolCall,
)
from silicore_dashboard.llm.gateway import GatewayCancelledError, GatewayError, ToolGateway
from silicore_dashboard.llm.policy import ProtectionPolicy
from silicore_dashboard.llm.provider import ToolResults
from silicore_dashboard.llm.tools import ToolCatalogue, ToolValidationError
from silicore_dashboard.rpc import RpcError
from test_llm_gateway import RecordingRequester, _context, _plan, _snapshot
from test_llm_orchestrator import FakeSession, Harness, _answer, _tools


def _fault(**overrides: Any) -> ToolCall:
    arguments: dict[str, Any] = {
        "ranges": [{"address": "0xe000ed00", "length": 4, "role": "status"}],
        "registers": ["pc", "lr"],
        **overrides,
    }
    return ToolCall("fault", "inspect_fault", arguments)


class FaultRequester(RecordingRequester):
    def __init__(self) -> None:
        super().__init__()
        self.bad_memory = False
        self.bad_registers = False
        self.pc = 16
        self.decode_available = True
        self.context = _context()
        self.expected_memory: list[dict[str, Any]] = [{"address": 0xE000ED00, "bytes": "40c20f41"}]
        self.confirm_cached_cpuid = True

    async def request(
        self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        if method == "target.context":
            self.requests.append((method, dict(params or {}), timeout))
            return _snapshot(self.context)
        self.requests.append((method, dict(params or {}), timeout))
        if method == "diagnostics.registers":
            return {
                "registers": (
                    [{"name": "other", "value": 1, "unavailable_reason": None}]
                    if self.bad_registers
                    else [
                        {"name": "pc", "value": self.pc, "unavailable_reason": None},
                        {"name": "lr", "value": None, "unavailable_reason": "unavailable"},
                    ]
                )
            }
        if method == "mi.execute":
            record = (
                "done"
                if self.bad_memory
                else 'done,memory=[{begin="0xe000ed00",offset="0x0",'
                'end="0xe000ed04",contents="40c20f41"}]'
            )
            return {"class": "done", "record": record, "output": []}
        if method == "diagnostics.decode_fault":
            assert params is not None
            assert params["memory"] == self.expected_memory
            assert params["registers"] == {"pc": self.pc}
            result = {
                "available": self.decode_available,
                "unavailable_reason": None if self.decode_available else "CPUID unavailable",
                "missing_memory": [],
                "missing_registers": [["lr"]],
                "input_byte_order": "little",
            }
            if "cached_cpuid" in params and self.confirm_cached_cpuid:
                result["reused_identification"] = {
                    "name": "CPUID",
                    "value": f"0x{params['cached_cpuid']:08X}",
                    "source": "architecture-probe",
                }
            return result
        raise AssertionError(f"unexpected method: {method}")


def test_complete_plan_is_approved_before_any_capture() -> None:
    async def run() -> None:
        requester = FaultRequester()

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            assert not any(method != "target.context" for method, _, _ in requester.requests)
            payload = json.loads(request.payload_json)
            calls = payload["rpc_calls"]
            assert [item["method"] for item in calls] == [
                "diagnostics.registers",
                "mi.execute",
                "diagnostics.decode_fault",
            ]
            assert calls[0]["params"]["names"] == ["pc", "lr"]
            assert "0xe000ed00 4" in calls[1]["params"]["command"]
            assert calls[2]["params"]["memory_from_calls"]
            assert "only known after" in calls[2]["params"]["note"]
            return request.respond(approved=True)

        (result,) = await ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
            _plan(_fault()), _context()
        )
        assert result.call_id == "fault" and not result.is_error
        operations = json.loads(result.content)["result"]["operations"]
        assert [item["tool"] for item in operations] == [
            "diagnostic_registers",
            "memory_read",
            "fault_decode",
        ]
        assert operations[-1]["observation"]["result"]["missing_registers"] == [["lr"]]
        decoder = next(
            params
            for method, params, _ in requester.requests
            if method == "diagnostics.decode_fault"
        )
        assert "cached_cpuid" not in decoder

    asyncio.run(run())


@pytest.mark.parametrize("approved", [True, False])
def test_cached_cpuid_requires_approval_and_never_adds_a_read(approved: bool) -> None:
    async def run() -> None:
        requester = FaultRequester()
        requester.context = replace(
            _context(), cpuid=ContextFact("0x410FC240", "architecture-probe")
        )
        requester.expected_memory = []

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            assert all(method == "target.context" for method, _, _ in requester.requests)
            payload = json.loads(request.payload_json)
            assert payload["rpc_calls"][-1]["params"]["cached_cpuid_from_context"] == {
                "value": "0x410FC240",
                "source": "architecture-probe",
                "unavailable_reason": None,
            }
            return request.respond(approved=approved)

        gateway = ToolGateway(requester, ProtectionPolicy(), approver=approve)
        plan = _plan(_fault(ranges=[], use_cached_cpuid=True))
        if not approved:
            with pytest.raises(GatewayError):
                await gateway.execute(plan, requester.context)
            assert all(method == "target.context" for method, _, _ in requester.requests)
            return
        (result,) = await gateway.execute(plan, requester.context)
        assert not result.is_error
        operations = json.loads(result.content)["result"]["operations"]
        assert [operation["tool"] for operation in operations] == [
            "diagnostic_registers",
            "fault_decode",
        ]
        decoder = next(
            params
            for method, params, _ in requester.requests
            if method == "diagnostics.decode_fault"
        )
        assert decoder["cached_cpuid"] == 0x410FC240
        assert not any(method == "mi.execute" for method, _, _ in requester.requests)
        assert (
            operations[-1]["observation"]["result"]["reused_identification"]["source"]
            == "architecture-probe"
        )

    asyncio.run(run())


@pytest.mark.parametrize("reason", ["missing", "stale", "old-server"])
def test_cached_cpuid_fails_closed(reason: str) -> None:
    async def run() -> None:
        requester = FaultRequester()
        context = replace(_context(), cpuid=ContextFact("0x410FC240", "architecture-probe"))
        requester.context = context
        requester.expected_memory = []
        if reason == "missing":
            context = _context()
            requester.context = context
        if reason == "old-server":
            requester.confirm_cached_cpuid = False

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            if reason == "stale":
                requester.context = replace(
                    context, cpuid=ContextFact(None, "architecture-probe", "changed")
                )
            return request.respond(approved=True)

        gateway = ToolGateway(requester, ProtectionPolicy(), approver=approve)
        plan = _plan(_fault(ranges=[], use_cached_cpuid=True))
        if reason in ("missing", "stale"):
            with pytest.raises(GatewayError):
                await gateway.execute(plan, context)
            assert all(method == "target.context" for method, _, _ in requester.requests)
        else:
            (result,) = await gateway.execute(plan, context)
            assert result.is_error
            assert "did not confirm cached CPUID" in result.content

    asyncio.run(run())


@pytest.mark.parametrize(
    ("value", "hex_value"),
    (
        (0, "0x00000000"),
        (0x08001234, "0x08001234"),
        (-1, "-0x00000001"),
        (0x100000000, "0x100000000"),
        (2**64 - 1, "0xffffffffffffffff"),
    ),
)
def test_fault_registers_include_hex_without_changing_decoder_input(
    value: int, hex_value: str
) -> None:
    async def run() -> None:
        requester = FaultRequester()
        requester.pc = value
        requester.decode_available = False

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        (result,) = await ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
            _plan(_fault()), _context()
        )
        document = json.loads(result.content)["result"]
        assert document["complete"] is True
        registers = document["operations"][0]["observation"]
        assert registers["register_values_hex"] == {"pc": hex_value}
        assert registers["result"]["registers"][1]["unavailable_reason"] == "unavailable"
        decode = document["operations"][-1]["observation"]["result"]
        assert decode["available"] is False
        assert decode["unavailable_reason"] == "CPUID unavailable"

    asyncio.run(run())


@pytest.mark.parametrize("reason", ["range", "registers", "memory", "composite", "rejected"])
def test_refusals_prevent_every_capture(reason: str) -> None:
    async def run() -> None:
        requester = FaultRequester()
        denied = {
            "registers": ("register_values",),
            "memory": ("memory_read",),
            "composite": ("inspect_fault",),
        }.get(reason, ())
        region = MemoryRegion(0xE000ED00, 0xE000ED04, "mmio", "local")
        policy = ProtectionPolicy(
            denied_tools=denied, denied_memory=(region,) if reason == "range" else ()
        )

        async def reject(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=False)

        with pytest.raises(GatewayError):
            await ToolGateway(requester, policy, approver=reject).execute(
                _plan(_fault()), _context()
            )
        assert all(method == "target.context" for method, _, _ in requester.requests)

    asyncio.run(run())


@pytest.mark.parametrize("broken", ["memory", "registers"])
def test_invalid_capture_stops_without_decode(broken: str) -> None:
    async def run() -> None:
        requester = FaultRequester()
        requester.bad_memory = broken == "memory"
        requester.bad_registers = broken == "registers"

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        (result,) = await ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
            _plan(_fault()), _context()
        )
        assert result.is_error and result.call_id == "fault"
        assert not any(method == "diagnostics.decode_fault" for method, _, _ in requester.requests)

    asyncio.run(run())


def test_fault_plan_validates_all_calls_and_dependencies() -> None:
    async def run() -> None:
        requester = FaultRequester()
        with pytest.raises(ToolValidationError):
            await ToolGateway(requester, ProtectionPolicy()).execute(
                _plan(_fault(), ToolCall("bad", "memory_read", {"address": 0, "length": 4097})),
                _context(),
            )
        assert not requester.requests

    asyncio.run(run())
    with pytest.raises(ToolValidationError):
        ToolCatalogue().prepare(
            _fault(ranges=[{"address": "0x1000", "length": 1, "role": "stack"}])
        )


def test_direct_assessment_and_approval_show_same_expanded_calls() -> None:
    plan = _plan(_fault())
    context = _context()
    decision = ProtectionPolicy().evaluate(plan, context)
    assert decision.outcome is PolicyOutcome.REQUIRE_APPROVAL
    request = create_approval_request(plan, context, decision)
    calls = json.loads(request.payload_json)["rpc_calls"]
    assert [call["method"] for call in calls] == [
        "diagnostics.registers",
        "mi.execute",
        "diagnostics.decode_fault",
    ]


def test_orchestrator_returns_one_correlated_fault_result() -> None:
    async def run() -> None:
        session = FakeSession(_tools(_fault()), _answer())
        harness = Harness(session, approve=True)
        harness.client.responses["diagnostics.registers"] = {
            "registers": [
                {"name": "pc", "value": 16, "unavailable_reason": None},
                {"name": "lr", "value": 32, "unavailable_reason": None},
            ]
        }
        harness.client.responses["mi.execute"] = {
            "class": "done",
            "record": 'done,memory=[{begin="0xe000ed00",offset="0x0",'
            'end="0xe000ed04",contents="40c20f41"}]',
            "output": [],
        }
        harness.client.responses["diagnostics.decode_fault"] = {
            "available": True,
            "unavailable_reason": None,
            "missing_memory": [],
            "missing_registers": [],
            "input_byte_order": "little",
        }
        assert (await harness.agent.submit("Inspect the fault")).reason == "completed"
        feedback = session.inputs[1]
        assert isinstance(feedback, ToolResults)
        (result,) = feedback.results
        assert result.call_id == "fault" and not result.is_error
        assert json.loads(result.content)["result"]["complete"]

    asyncio.run(run())


def test_schema_and_capture_bounds() -> None:
    catalogue = ToolCatalogue()
    schema = next(
        item.input_schema
        for item in catalogue.definitions(black_box=True)
        if item.name == "inspect_fault"
    )
    validator = Draft202012Validator(schema)
    assert validator.is_valid(_fault().arguments)
    assert not validator.is_valid(
        _fault(ranges=[{"address": "bogus", "length": 1, "role": "status"}]).arguments
    )
    for ranges in (
        [{"address": "0xffffffffffffffff", "length": 2, "role": "status"}],
        [
            {"address": "0x1000", "length": 4, "role": "status"},
            {"address": "0x1002", "length": 4, "role": "status"},
        ],
    ):
        with pytest.raises(ToolValidationError):
            catalogue.prepare(_fault(ranges=ranges))
    stack = _fault(
        ranges=[{"address": "0x20000000", "length": 32, "role": "stack"}],
        registers=["lr", "psp"],
        include_stack=True,
    )
    assert validator.is_valid(stack.arguments)
    catalogue.prepare(stack)


def test_cancellation_keeps_completed_capture_and_parent_id() -> None:
    class BlockingRequester(FaultRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "mi.execute":
                self.started.set()
                await asyncio.Event().wait()
            return await super().request(method, params, timeout)

    async def run() -> None:
        requester = BlockingRequester()

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        task = asyncio.create_task(
            ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
                _plan(_fault()), _context()
            )
        )
        await asyncio.wait_for(requester.started.wait(), 1)
        task.cancel()
        with pytest.raises(GatewayCancelledError) as failure:
            await task
        assert failure.value.pending_call_id == "fault"
        (partial,) = failure.value.results
        assert partial.call_id == "fault" and partial.is_error
        assert (
            json.loads(partial.content)["result"]["operations"][0]["tool"] == "diagnostic_registers"
        )

    asyncio.run(run())


def test_internal_diagnostic_calls_cannot_be_dispatched_directly() -> None:
    async def run() -> None:
        requester = FaultRequester()
        with pytest.raises(GatewayError, match="prepared fault"):
            await ToolGateway(requester, ProtectionPolicy()).execute(
                _plan(ToolCall("direct", "diagnostic_registers", {"names": ["pc"]})),
                _context(),
            )
        assert not requester.requests

    asyncio.run(run())


def test_context_failure_preserves_completed_capture() -> None:
    class ContextFailure(FaultRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "target.context" and any(
                previous == "diagnostics.registers" for previous, _, _ in self.requests
            ):
                raise RpcError(-32000, "connection lost")
            return await super().request(method, params, timeout)

    async def run() -> None:
        requester = ContextFailure()

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        with pytest.raises(GatewayError, match="cannot verify") as failure:
            await ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
                _plan(_fault()), _context()
            )
        (partial,) = failure.value.results
        assert partial.call_id == "fault" and partial.is_error
        assert (
            json.loads(partial.content)["result"]["operations"][0]["tool"] == "diagnostic_registers"
        )
        assert not any(method == "mi.execute" for method, _, _ in requester.requests)

    asyncio.run(run())


def test_composite_policy_change_stops_before_next_read() -> None:
    async def run() -> None:
        requester = FaultRequester()

        class ChangingPolicy(ProtectionPolicy):
            def evaluate(self, plan: ActionPlan, context: TargetContext) -> PolicyDecision:
                if any(step.call.name == "inspect_fault" for step in plan.steps) and any(
                    method == "diagnostics.registers" for method, _, _ in requester.requests
                ):
                    return PolicyDecision(PolicyOutcome.DENY, ("fault inspection is now denied",))
                return super().evaluate(plan, context)

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        with pytest.raises(GatewayError, match="policy changed") as failure:
            await ToolGateway(requester, ChangingPolicy(), approver=approve).execute(
                _plan(_fault()), _context()
            )
        assert failure.value.results[0].call_id == "fault"
        assert not any(method == "mi.execute" for method, _, _ in requester.requests)

    asyncio.run(run())


def test_parent_approval_requirement_cannot_be_weakened_by_expansion() -> None:
    class ParentApproval(ProtectionPolicy):
        def evaluate(self, plan: ActionPlan, context: TargetContext) -> PolicyDecision:
            if any(step.call.name == "inspect_fault" for step in plan.steps):
                return PolicyDecision(PolicyOutcome.REQUIRE_APPROVAL, ("parent needs approval",))
            return PolicyDecision(PolicyOutcome.ALLOW, ("children allowed",))

    async def run() -> None:
        requester = FaultRequester()
        with pytest.raises(GatewayError, match="blocked"):
            await ToolGateway(requester, ParentApproval()).execute(_plan(_fault()), _context())
        assert not requester.requests

    asyncio.run(run())
