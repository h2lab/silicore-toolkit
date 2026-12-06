# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Code-marked reads are disassembled only after an approved bounded memory read."""

import asyncio
import json

import pytest

from silicore_dashboard.llm.approval import ApprovalRequest, ApprovalResponse
from silicore_dashboard.llm.contracts import JsonObject, ToolCall
from silicore_dashboard.llm.disassembly import disassemble_thumb
from silicore_dashboard.llm.gateway import GatewayError, ToolGateway
from silicore_dashboard.llm.policy import ProtectionPolicy
from silicore_dashboard.llm.tools import ToolCatalogue, ToolValidationError
from test_llm_gateway import RecordingRequester, _context, _plan


def test_optional_format_is_not_advertised_without_capstone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("silicore_dashboard.llm.tools.available", lambda: False)
    catalogue = ToolCatalogue()
    schema = next(
        tool.input_schema for tool in catalogue.definitions() if tool.name == "memory_read"
    )
    assert "instruction_set" not in schema["properties"]
    with pytest.raises(ToolValidationError, match="unknown arguments"):
        catalogue.prepare(
            ToolCall("read", "memory_read", {"address": 0, "length": 2, "instruction_set": "thumb"})
        )


@pytest.mark.parametrize(
    "arguments",
    [
        {"address": "0x1", "length": 2, "instruction_set": "thumb"},
        {"address": "0xfffffffe", "length": 4, "instruction_set": "thumb"},
        {"address": "0x0", "length": 129, "instruction_set": "thumb"},
        {"address": "0x0", "length": 2, "instruction_set": "arm"},
    ],
)
def test_invalid_code_ranges_are_rejected_before_dispatch(
    arguments: JsonObject, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("silicore_dashboard.llm.tools.available", lambda: True)
    with pytest.raises(ToolValidationError):
        ToolCatalogue().prepare(ToolCall("read", "memory_read", arguments))


def test_thumb_disassembly_and_incomplete_input_are_explicit() -> None:
    pytest.importorskip("capstone")
    push = disassemble_thumb({"bytes": "08 b5", "address": 0x08000FFC})
    assert push["complete"] is True
    assert push["instructions"] == [
        {
            "address": "0x08000ffc",
            "bytes": "08b5",
            "halfwords": ["0xb508"],
            "mnemonic": "push",
            "operands": "{r3, lr}",
        }
    ]
    branch = disassemble_thumb({"bytes": "00f006f8", "address": 0x08000200})
    assert branch["instructions"] == [
        {
            "address": "0x08000200",
            "bytes": "00f006f8",
            "halfwords": ["0xf000", "0xf806"],
            "mnemonic": "bl",
            "operands": "#0x8000210",
        }
    ]
    partial = disassemble_thumb({"bytes": "08b500f0", "address": 0x08000FFC})
    assert partial["complete"] is False
    assert partial["remaining_bytes"] == "00f0"
    assert len(partial["instructions"]) == 1


def test_gateway_requires_approval_and_disassembles_the_single_read() -> None:
    pytest.importorskip("capstone")
    response = {
        "class": "done",
        "record": 'done,memory=[{begin="0x8000ffc",offset="0x0",end="0x8001000",contents="08b500bf"}]',
        "output": [],
    }
    requester = RecordingRequester(response=response)
    call = ToolCall(
        "read", "memory_read", {"address": "0x08000ffc", "length": 4, "instruction_set": "thumb"}
    )

    async def run() -> None:
        with pytest.raises(GatewayError):
            await ToolGateway(requester, ProtectionPolicy()).execute(_plan(call), _context())
        assert requester.requests == []

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=True)

        gateway = ToolGateway(requester, ProtectionPolicy(), approver=approve)
        (result,) = await gateway.execute(_plan(call), _context())
        assert not result.is_error
        envelope = json.loads(result.content)
        assert envelope["disassembly"]["instructions"][0]["operands"] == "{r3, lr}"
        assert envelope["words_32"] == {
            "start_address": "0x8000ffc",
            "little_endian": ["0xbf00b508"],
            "big_endian": ["0x08b500bf"],
            "trailing_bytes": "",
        }
        assert [method for method, _, _ in requester.requests] == ["target.context", "mi.execute"]

    asyncio.run(run())


def test_invalid_memory_result_is_not_reported_as_decoded() -> None:
    pytest.importorskip("capstone")
    requester = RecordingRequester(response={"class": "done", "record": "done", "output": []})
    call = ToolCall("read", "memory_read", {"address": 0, "length": 2, "instruction_set": "thumb"})

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        return request.respond(approved=True)

    result = asyncio.run(
        ToolGateway(requester, ProtectionPolicy(), approver=approve).execute(
            _plan(call), _context()
        )
    )
    assert result[0].is_error
    assert "code disassembly failed" in result[0].content
