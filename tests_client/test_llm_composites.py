# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Composite inspection retains the gateway's per-operation protections."""

import asyncio
from collections.abc import Mapping
from dataclasses import asdict, replace
import hashlib
import json
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from silicore_dashboard.llm.approval import (
    ApprovalRequest,
    ApprovalResponse,
    create_approval_request,
)
from silicore_dashboard.llm.contracts import ContextFact, ToolCall
from silicore_dashboard.llm.contracts import PolicyOutcome
from silicore_dashboard.llm.confidentiality import Redactor
from silicore_dashboard.llm.composites.peripheral import validate_read_response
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


def _peripheral(**arguments: Any) -> ToolCall:
    return ToolCall(
        "peripheral",
        "target_inspect",
        {"operation": "peripheral_inspect", "peripheral": "GPIOA", **arguments},
    )


def _svd_metadata(*, size: int = 32, access: str | None = "read-write") -> dict[str, Any]:
    result: dict[str, Any] = {
        "device": "Test",
        "address_unit_bits": 8,
        "peripheral": "GPIOA",
        "base_address": 0x48000000,
        "registers": [
            {
                "name": "CR",
                "description": "Control",
                "address_offset": 4,
                "size": size,
                "access": access,
                "fields": [
                    {
                        "name": "MODE",
                        "description": "Mode",
                        "bit_offset": 0,
                        "bit_width": 4,
                        "access": None,
                    }
                ],
            }
        ],
        "total_registers": 1,
        "truncated": False,
        "fields_included": True,
    }
    encoded = json.dumps(result, sort_keys=True, ensure_ascii=True).encode("ascii")
    result["fingerprint"] = hashlib.sha256(encoded).hexdigest()
    return result


class _SvdRequester(RecordingRequester):
    def __init__(self, metadata: dict[str, Any] | None = None) -> None:
        super().__init__()
        self.metadata = _svd_metadata() if metadata is None else metadata

    async def request(
        self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        if method in ("svd.inspect", "svd.read_register"):
            self.requests.append((method, dict(params or {}), timeout))
            if method == "svd.inspect":
                return self.metadata
            return {
                "address": 0x48000004,
                "length": 4,
                "bytes": "12345678",
                "little_endian": 0x78563412,
                "big_endian": 0x12345678,
                "fields": [{"name": "MODE", "little_endian": 2, "big_endian": 8}],
            }
        return await super().request(method, params, timeout)


@pytest.mark.parametrize(
    ("order", "value", "set_fields", "clear_fields"),
    [
        ("little", "0x78563412", ["LOW"], ["HIGH"]),
        ("big", "0x12345678", ["HIGH"], ["LOW"]),
    ],
)
def test_peripheral_groups_values_using_live_gdb_order(
    order: str, value: str, set_fields: list[str], clear_fields: list[str]
) -> None:
    async def exercise() -> None:
        metadata = _svd_metadata()
        metadata["registers"][0]["fields"] = [
            {"name": "LOW", "description": "", "bit_offset": 1, "bit_width": 1, "access": None},
            {"name": "HIGH", "description": "", "bit_offset": 3, "bit_width": 1, "access": None},
        ]
        encoded = json.dumps(
            {key: item for key, item in metadata.items() if key != "fingerprint"},
            sort_keys=True,
            ensure_ascii=True,
        ).encode("ascii")
        metadata["fingerprint"] = hashlib.sha256(encoded).hexdigest()
        context = replace(_context(), gdb_byte_order=ContextFact(order, "gdb"))

        class Requester(_SvdRequester):
            async def request(
                self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
            ) -> Any:
                if method == "target.context":
                    return json.loads(json.dumps(asdict(context)))
                response = await super().request(method, params, timeout)
                if method == "svd.read_register":
                    response["fields"] = [
                        {"name": "LOW", "little_endian": 1, "big_endian": 0},
                        {"name": "HIGH", "little_endian": 0, "big_endian": 1},
                    ]
                return response

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        (result,) = await ToolGateway(
            Requester(metadata), ProtectionPolicy(), approver=approve
        ).execute(_plan(_peripheral(registers=["CR"], include_values=True)), context)
        read = json.loads(result.content)["result"]["operations"][1]["observation"]["result"]
        assert read["gdb_interpretation"] == {
            "byte_order": order,
            "source": "gdb",
            "value_hex": value,
            "single_bit_fields": {"set": set_fields, "clear": clear_fields},
        }
        assert read["little_endian_hex"] == "0x78563412"
        assert read["big_endian_hex"] == "0x12345678"

    asyncio.run(exercise())


def test_peripheral_schema_requires_explicit_registers_for_values() -> None:
    catalogue = ToolCatalogue()
    schema = next(
        tool.input_schema
        for tool in catalogue.definitions(black_box=True)
        if tool.name == "target_inspect"
    )
    validator = Draft202012Validator(schema)
    assert validator.is_valid(_peripheral(registers=["CR"], include_values=True).arguments)
    assert not validator.is_valid(_peripheral(include_values=True).arguments)
    assert not validator.is_valid(_peripheral(registers=[]).arguments)
    with pytest.raises(ToolValidationError):
        catalogue.prepare(_peripheral(include_values=True))


def test_peripheral_approval_contains_exact_reads_after_metadata_preparation() -> None:
    async def exercise() -> None:
        requester = _SvdRequester()
        approvals: list[ApprovalRequest] = []

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            approvals.append(request)
            assert [method for method, _, _ in requester.requests].count("svd.inspect") == 1
            assert not any(method == "svd.read_register" for method, _, _ in requester.requests)
            calls = json.loads(request.payload_json)["rpc_calls"]
            read = next(call for call in calls if call["method"] == "svd.read_register")
            assert read["params"]["address"] == 0x48000004
            assert read["params"]["length"] == 4
            return request.respond(approved=True)

        (result,) = await ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
            _plan(_peripheral(registers=["CR"], include_values=True)), _context()
        )
        assert len(approvals) == 1
        assert result.call_id == "peripheral" and not result.is_error
        operations = json.loads(result.content)["result"]["operations"]
        assert [operation["tool"] for operation in operations] == [
            "svd_inspect",
            "svd_read_register",
        ]
        read = operations[1]["observation"]["result"]
        assert read["address"] == 0x48000004
        assert read["address_hex"] == "0x48000004"
        assert read["peripheral_base_address_hex"] == "0x48000000"
        assert read["little_endian"] == 0x78563412
        assert read["big_endian"] == 0x12345678
        assert read["little_endian_hex"] == "0x78563412"
        assert read["big_endian_hex"] == "0x12345678"
        assert read["fields"][0]["big_endian"] == 8
        assert len([r for r in requester.requests if r[0] == "svd.read_register"]) == 1

    asyncio.run(exercise())


def test_peripheral_exposes_matching_read_enumerations_in_both_byte_orders() -> None:
    async def exercise() -> None:
        metadata = _svd_metadata()
        metadata["registers"][0]["fields"][0]["enumerated_values"] = [
            {"name": "OUTPUT", "description": "Output mode", "value": 2},
            {"name": "INPUT", "description": "Input mode", "value": 8},
        ]
        encoded = json.dumps(
            {key: value for key, value in metadata.items() if key != "fingerprint"},
            sort_keys=True,
            ensure_ascii=True,
        ).encode("ascii")
        metadata["fingerprint"] = hashlib.sha256(encoded).hexdigest()
        requester = _SvdRequester(metadata)

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        (result,) = await ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
            _plan(_peripheral(registers=["CR"], include_values=True)), _context()
        )
        assert not result.is_error
        read = json.loads(result.content)["result"]["operations"][1]["observation"]["result"]
        assert read["fields"][0]["little_endian_enumeration"] == {
            "name": "OUTPUT",
            "description": "Output mode",
        }
        assert read["fields"][0]["big_endian_enumeration"] == {
            "name": "INPUT",
            "description": "Input mode",
        }

    asyncio.run(exercise())


def test_svd_unmatched_enumeration_is_null() -> None:
    metadata = _svd_metadata()
    metadata["registers"][0]["fields"][0]["enumerated_values"] = [
        {"name": "OUTPUT", "description": "Output mode", "value": 2}
    ]
    response = {
        "address": 0x48000004,
        "length": 4,
        "bytes": "12345678",
        "little_endian": 0x78563412,
        "big_endian": 0x12345678,
        "fields": [{"name": "MODE", "little_endian": 2, "big_endian": 8}],
    }
    call = ToolCall(
        "read", "svd_read_register", {"address": 0x48000004, "length": 4, "register": "CR"}
    )
    fields = validate_read_response(response, call, metadata)["fields"]
    assert fields[0]["little_endian_enumeration"]["name"] == "OUTPUT"  # type: ignore[index]
    assert fields[0]["big_endian_enumeration"] is None  # type: ignore[index]


@pytest.mark.parametrize(
    "values",
    [
        [{"name": "BAD", "description": "", "value": True}],
        [{"name": "BAD", "description": "", "value": 16}],
        [
            {"name": "A", "description": "", "value": 1},
            {"name": "B", "description": "", "value": 1},
        ],
    ],
)
def test_peripheral_rejects_malformed_enumerations_before_read(
    values: list[dict[str, Any]],
) -> None:
    async def exercise() -> None:
        metadata = _svd_metadata()
        metadata["registers"][0]["fields"][0]["enumerated_values"] = values
        encoded = json.dumps(
            {key: value for key, value in metadata.items() if key != "fingerprint"},
            sort_keys=True,
            ensure_ascii=True,
        ).encode("ascii")
        metadata["fingerprint"] = hashlib.sha256(encoded).hexdigest()
        requester = _SvdRequester(metadata)
        with pytest.raises(GatewayError, match="SVD preparation failed"):
            await ToolGateway(requester, ProtectionPolicy()).execute(
                _plan(_peripheral(registers=["CR"], include_values=True)), _context()
            )
        assert not any(method == "svd.read_register" for method, _, _ in requester.requests)

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("raw", "little", "big", "little_hex", "big_hex"),
    [
        ("01", 1, 1, "0x01", "0x01"),
        (
            "0100000000000080",
            0x8000000000000001,
            0x0100000000000080,
            "0x8000000000000001",
            "0x0100000000000080",
        ),
    ],
)
def test_svd_hex_values_preserve_register_width(
    raw: str, little: int, big: int, little_hex: str, big_hex: str
) -> None:
    length = len(raw) // 2
    response = {
        "address": 0x48000004,
        "length": length,
        "bytes": raw,
        "little_endian": little,
        "big_endian": big,
        "fields": [{"name": "MODE", "little_endian": little & 15, "big_endian": big & 15}],
    }
    call = ToolCall(
        "read", "svd_read_register", {"address": 0x48000004, "length": length, "register": "CR"}
    )
    result = validate_read_response(response, call, _svd_metadata(size=length * 8))
    assert result["little_endian_hex"] == little_hex
    assert result["big_endian_hex"] == big_hex
    assert "little_endian_hex" not in response


def test_svd_single_bit_summary_uses_both_byte_orders_without_interpreting_fields() -> None:
    metadata = _svd_metadata()
    metadata["registers"][0]["fields"] = [
        {"name": "ENABLE", "bit_offset": 0, "bit_width": 1},
        {"name": "READY", "bit_offset": 24, "bit_width": 1},
        {"name": "MODE", "bit_offset": 4, "bit_width": 2},
    ]
    response = {
        "address": 0x48000004,
        "length": 4,
        "bytes": "01000000",
        "little_endian": 1,
        "big_endian": 0x01000000,
        "fields": [
            {"name": "ENABLE", "little_endian": 1, "big_endian": 0},
            {"name": "READY", "little_endian": 0, "big_endian": 1},
            {"name": "MODE", "little_endian": 0, "big_endian": 0},
        ],
    }
    call = ToolCall(
        "read", "svd_read_register", {"address": 0x48000004, "length": 4, "register": "CR"}
    )
    result = validate_read_response(
        response, call, metadata, ContextFact(None, "gdb", "unrecognized output")
    )
    assert result["gdb_interpretation"] == {"unavailable_reason": "unrecognized output"}
    assert result["single_bit_fields"] == {
        "little_endian": {"set": ["ENABLE"], "clear": ["READY"]},
        "big_endian": {"set": ["READY"], "clear": ["ENABLE"]},
    }


@pytest.mark.parametrize("reason", ["fields_not_requested", "oversized"])
def test_svd_single_bit_summary_reports_unavailability(reason: str) -> None:
    metadata = _svd_metadata()
    fields = metadata["registers"][0]["fields"]
    if reason == "fields_not_requested":
        metadata["fields_included"] = False
        fields.clear()
        values: list[dict[str, Any]] = []
        message = "SVD field metadata was not requested"
    else:
        fields[:] = [{"name": "x" * 3000, "bit_offset": 0, "bit_width": 1}]
        values = [{"name": "x" * 3000, "little_endian": 1, "big_endian": 0}]
        message = "single-bit field summary exceeds the size limit"
    response = {
        "address": 0x48000004,
        "length": 4,
        "bytes": "01000000",
        "little_endian": 1,
        "big_endian": 0x01000000,
        "fields": values,
    }
    call = ToolCall(
        "read", "svd_read_register", {"address": 0x48000004, "length": 4, "register": "CR"}
    )
    result = validate_read_response(response, call, metadata)
    assert result["single_bit_fields"] == {"unavailable_reason": message}


@pytest.mark.parametrize("reason", ["denied-range", "denied-tool", "rejected", "invalid-access"])
def test_peripheral_never_reads_when_policy_or_metadata_blocks(reason: str) -> None:
    from silicore_dashboard.llm.contracts import MemoryRegion

    async def exercise() -> None:
        requester = _SvdRequester(
            _svd_metadata(access="write-only") if reason == "invalid-access" else None
        )
        policy = ProtectionPolicy(
            denied_tools=("memory_read",) if reason == "denied-tool" else (),
            denied_memory=(
                (MemoryRegion(0x48000004, 0x48000008, "mmio", "local"),)
                if reason == "denied-range"
                else ()
            ),
        )

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=reason != "rejected")

        with pytest.raises(GatewayError):
            await ToolGateway(requester, policy, approver=approve).execute(
                _plan(_peripheral(registers=["CR"], include_values=True)), _context()
            )
        assert any(method == "svd.inspect" for method, _, _ in requester.requests)
        assert not any(method == "svd.read_register" for method, _, _ in requester.requests)

    asyncio.run(exercise())


def test_peripheral_validates_the_whole_plan_before_preparing_metadata() -> None:
    async def exercise() -> None:
        requester = _SvdRequester()
        with pytest.raises(ToolValidationError):
            await ToolGateway(requester, ProtectionPolicy()).execute(
                _plan(
                    _peripheral(), ToolCall("bad", "memory_read", {"address": 0, "length": 4097})
                ),
                _context(),
            )
        assert requester.requests == []

    asyncio.run(exercise())


def test_peripheral_metadata_only_never_reads_target_memory() -> None:
    async def exercise() -> None:
        requester = _SvdRequester()
        (result,) = await ToolGateway(requester, ProtectionPolicy()).execute(
            _plan(_peripheral()), _context()
        )
        assert not result.is_error
        assert json.loads(result.content)["result"]["complete"]
        assert [method for method, _, _ in requester.requests if method != "target.context"] == [
            "svd.inspect"
        ]

    asyncio.run(exercise())


def test_peripheral_plan_is_detached_before_metadata_preparation() -> None:
    call = _peripheral(registers=["CR"], include_values=False)

    class MutatingRequester(_SvdRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "svd.inspect":
                call.arguments["include_values"] = True
            return await super().request(method, params, timeout)

    async def exercise() -> None:
        requester = MutatingRequester()
        (result,) = await ToolGateway(requester, ProtectionPolicy()).execute(
            _plan(call), _context()
        )
        assert not result.is_error
        assert not any(method == "svd.read_register" for method, _, _ in requester.requests)

    asyncio.run(exercise())


def test_unknown_svd_access_is_explicit_in_approval() -> None:
    async def exercise() -> None:
        requester = _SvdRequester(_svd_metadata(access=None))

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            payload = json.loads(request.payload_json)
            assert any(
                "SVD register access: unknown" in reason for reason in payload["policy"]["reasons"]
            )
            read = next(
                step
                for step in payload["plan"]["steps"]
                if step["call"]["name"] == "svd_read_register"
            )
            assert read["call"]["arguments"]["register_access"] == "unknown"
            return request.respond(approved=True)

        (result,) = await ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
            _plan(_peripheral(registers=["CR"], include_values=True)), _context()
        )
        assert not result.is_error

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "metadata",
    [
        {"error": "no SVD device is loaded"},
        {"peripheral": "GPIOA"},
        {**_svd_metadata(), "fingerprint": "0" * 64},
    ],
)
def test_peripheral_reports_failed_metadata_preparation(metadata: dict[str, Any]) -> None:
    async def exercise() -> None:
        requester = _SvdRequester(metadata)
        with pytest.raises(GatewayError, match="SVD preparation failed") as failure:
            await ToolGateway(requester, ProtectionPolicy()).execute(
                _plan(_peripheral(registers=["CR"])), _context()
            )
        assert failure.value.results[0].call_id == "peripheral"
        assert failure.value.results[0].is_error
        operation = json.loads(failure.value.results[0].content)["result"]["operations"][0]
        assert operation["is_error"]
        assert not any(method == "svd.read_register" for method, _, _ in requester.requests)

    asyncio.run(exercise())


@pytest.mark.parametrize("error_response", [{"error": "SVD metadata changed"}, {"bytes": "bad"}])
def test_peripheral_read_error_is_partial_and_correlated(error_response: dict[str, Any]) -> None:
    class FailedRead(_SvdRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "svd.read_register":
                self.requests.append((method, dict(params or {}), timeout))
                return error_response
            return await super().request(method, params, timeout)

    async def exercise() -> None:
        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        requester = FailedRead()
        (result,) = await ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
            _plan(_peripheral(registers=["CR"], include_values=True)), _context()
        )
        assert result.call_id == "peripheral" and result.is_error
        data = json.loads(result.content)["result"]
        assert not data["complete"]
        assert data["operations"][-1]["is_error"]

    asyncio.run(exercise())


def test_peripheral_stops_after_a_later_register_read_fails() -> None:
    metadata = _svd_metadata()
    metadata["registers"].append({**metadata["registers"][0], "name": "SR", "address_offset": 8})
    metadata["total_registers"] = 2
    metadata.pop("fingerprint")
    metadata["fingerprint"] = hashlib.sha256(
        json.dumps(metadata, sort_keys=True, ensure_ascii=True).encode("ascii")
    ).hexdigest()

    class SecondReadFails(_SvdRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "svd.read_register" and params is not None and params["register"] == "SR":
                self.requests.append((method, dict(params), timeout))
                return {"error": "target unavailable"}
            return await super().request(method, params, timeout)

    async def exercise() -> None:
        requester = SecondReadFails(metadata)

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        (result,) = await ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
            _plan(_peripheral(registers=["CR", "SR"], include_values=True)), _context()
        )
        operations = json.loads(result.content)["result"]["operations"]
        assert result.is_error
        assert [operation["is_error"] for operation in operations] == [False, False, True]
        assert len([r for r in requester.requests if r[0] == "svd.read_register"]) == 2

    asyncio.run(exercise())


def test_cancellation_during_svd_preparation_reports_the_model_call() -> None:
    class BlockingMetadata(_SvdRequester):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "svd.inspect":
                self.started.set()
                await asyncio.Event().wait()
            return await super().request(method, params, timeout)

    async def exercise() -> None:
        requester = BlockingMetadata()
        task = asyncio.create_task(
            ToolGateway(requester, ProtectionPolicy()).execute(_plan(_peripheral()), _context())
        )
        await requester.started.wait()
        task.cancel()
        with pytest.raises(GatewayCancelledError) as failure:
            await task
        assert failure.value.pending_call_id == "peripheral"
        assert not any(method == "svd.read_register" for method, _, _ in requester.requests)

    asyncio.run(exercise())


def test_peripheral_obeys_svd_prohibition_before_preparation() -> None:
    async def exercise() -> None:
        requester = _SvdRequester()
        with pytest.raises(GatewayError, match="blocked"):
            await ToolGateway(
                requester, ProtectionPolicy(denied_tools=("svd_peripherals",))
            ).execute(_plan(_peripheral()), _context())
        assert requester.requests == []

    asyncio.run(exercise())


def test_internal_svd_register_read_cannot_bypass_preparation() -> None:
    async def exercise() -> None:
        requester = _SvdRequester()
        call = ToolCall(
            "read",
            "svd_read_register",
            {
                "peripheral": "GPIOA",
                "registers": ["CR"],
                "include_fields": True,
                "fingerprint": _svd_metadata()["fingerprint"],
                "register": "CR",
                "register_access": "read-write",
                "address": 0x48000004,
                "length": 4,
            },
        )
        with pytest.raises(GatewayError, match="require a prepared"):
            await ToolGateway(requester, ProtectionPolicy()).execute(_plan(call), _context())
        assert requester.requests == []

    asyncio.run(exercise())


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
