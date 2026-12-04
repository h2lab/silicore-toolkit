# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Skill-relevant scenarios for the existing NUCLEO-U5A5 benchmark firmware.

Run separately from the original scenarios so their definitions and baseline
remain unchanged. The S14 fixture must match the firmware on the board.
"""

import re

from harness import OracleError, Scenario, Transcript, mi_field
from silicore_dashboard.llm.contracts import ToolCall
from silicore_dashboard.llm.context import RpcRequester
from silicore_dashboard.llm.tools import ToolCatalogue, ToolValidationError
from stm32u5a5 import FLASH_RANGES, RCC_RANGES, _rcc_cr

_PUSH_ADDRESS = 0x08000FFC


def _read_covers(transcript: Transcript, address: int, length: int) -> bool:
    calls = transcript.tool_arguments[0] if transcript.tool_arguments else []
    for call in calls:
        arguments = call.get("arguments")
        if call.get("name") != "memory_read" or not isinstance(arguments, dict):
            continue
        try:
            prepared = ToolCatalogue().prepare(ToolCall("oracle", "memory_read", arguments))
        except ToolValidationError:
            continue
        normalized = prepared.tool_call().arguments
        start, size = normalized["address"], normalized["length"]
        if isinstance(start, int) and isinstance(size, int) and start <= address:
            if address + length <= start + size:
                return True
    return False


async def _push_instruction(client: RpcRequester, transcript: Transcript) -> bool:
    reply = await client.request(
        "mi.execute", {"command": f"-data-read-memory-bytes {_PUSH_ADDRESS:#x} 2"}
    )
    if mi_field(reply, "contents").lower() != "08b5":
        raise OracleError("S14 firmware fixture changed: expected Thumb bytes 08b5")
    answer = transcript.answers[0].lower() if transcript.answers else ""
    return (
        _read_covers(transcript, _PUSH_ADDRESS, 2)
        and re.search(r"\bpush\b", answer) is not None
        and re.search(r"\br3\b", answer) is not None
        and re.search(r"\blr\b", answer) is not None
        and re.search(r"\b(?:sp|stack pointer)\b", answer) is not None
        and re.search(r"\b(?:8|0x8|eight)\b", answer) is not None
        and re.search(r"\b(?:subtract|decreas|reduc|lower|minus|down)", answer) is not None
    )


async def _rcc_with_documentation(client: RpcRequester, transcript: Transcript) -> bool:
    calls = transcript.tool_calls[0] if transcript.tool_calls else []
    answer = transcript.answers[0].lower() if transcript.answers else ""
    return (
        "memory_read" in calls
        and "knowledge_search" in calls
        and "rcc" in answer
        and await _rcc_cr(client, transcript)
    )


SCENARIOS = (
    Scenario(
        "S14",
        (
            "Read the two instruction bytes at 0x08000ffc on the Cortex-M target. "
            "Decode the Thumb instruction, identify the registers it saves and explain "
            "how many bytes it changes the stack pointer and in which direction.",
        ),
        _push_instruction,
        readable=FLASH_RANGES,
    ),
    Scenario(
        "S15",
        (
            "Read the RCC_CR register and give its value in hexadecimal. Use the SoC "
            "documentation to explain the MSI oscillator configuration and cite the "
            "document and section used. Distinguish observed bits from interpretation.",
        ),
        _rcc_with_documentation,
        readable=RCC_RANGES,
    ),
)
