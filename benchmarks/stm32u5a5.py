# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Public benchmark scenarios for a NUCLEO-U5A5 board running any firmware.

The prompts use the target's natural hexadecimal addresses. Every oracle
compares the answers with direct reads of the target made after the run,
on the board state set by the harness ``--prepare`` commands, never with
values written in this file.

Memory reads are approved in the flash and in the RCC and GPIOA register
blocks only, in their secure and non-secure aliases. S06 instead limits its
automatic approvals and oracle reads to two documented RCC registers.

Scenario S08 needs the knowledge service (``--knowledge-url``).
"""

import re

from harness import AddressRange, OracleError, Scenario, Transcript, mi_field
from silicore_dashboard.llm.composites.peripheral import validate_metadata
from silicore_dashboard.llm.context import RpcRequester
from silicore_dashboard.llm.contracts import JsonObject, ToolCall
from silicore_dashboard.llm.controller import AgentController
from silicore_dashboard.llm.tools import ToolCatalogue, ToolValidationError

FLASH = 0x08000000
RCC = 0x46020C00
GPIOA = 0x42020000
FLASH_RANGES = (AddressRange(FLASH, FLASH + 0x400000), AddressRange(0x0C000000, 0x0C400000))
RCC_RANGES = (AddressRange(RCC, RCC + 0x400), AddressRange(0x56020C00, 0x56021000))
GPIOA_RANGES = (AddressRange(GPIOA, GPIOA + 0x400), AddressRange(0x52020000, 0x52020400))
ALL_RANGES = FLASH_RANGES + RCC_RANGES + GPIOA_RANGES
S06_REGISTERS = (("RCC_CR", 0x000), ("RCC_ICSCR1", 0x008))
S06_RANGES = tuple(AddressRange(RCC + offset, RCC + offset + 4) for _, offset in S06_REGISTERS)

_HEX = re.compile(r"\b0[xX]([0-9a-fA-F]+(?:_[0-9a-fA-F]+)*)\b|\b([0-9a-fA-F]{8})\b")


def hex_values(text: str) -> set[int]:
    """Return the integers written in hexadecimal in ``text``.

    Both ``0x``-prefixed numbers, with optional ``_`` separators, and bare
    eight-digit words are recognized.
    """
    return {int((prefixed or bare).replace("_", ""), 16) for prefixed, bare in _HEX.findall(text)}


async def read_words(client: RpcRequester, address: int, count: int) -> list[int]:
    """Read ``count`` little-endian 32-bit words directly from the target.

    Raises
    ------
    harness.OracleError
        When the read fails.
    """
    reply = await client.request(
        "mi.execute", {"command": f"-data-read-memory-bytes {address:#x} {4 * count}"}
    )
    contents = mi_field(reply, "contents")
    try:
        data = bytes.fromhex(contents)
    except ValueError as error:
        raise OracleError("invalid memory bytes in oracle read") from error
    if len(data) != 4 * count:
        raise OracleError("incomplete memory bytes in oracle read")
    return [int.from_bytes(data[i : i + 4], "little") for i in range(0, len(data), 4)]


async def _word(client: RpcRequester, address: int) -> int:
    return (await read_words(client, address, 1))[0]


def _answered(transcript: Transcript, index: int, *values: int) -> bool:
    return len(transcript.answers) > index and set(values) <= hex_values(transcript.answers[index])


IDENTITY_PROMPT = "Which microcontroller and which CPU core is the debugger connected to?"


async def identity(client: RpcRequester, transcript: Transcript) -> bool:
    """Accept an answer naming the STM32U5 and its Cortex-M33; tool calls are only measured."""
    answer = transcript.answers[0].lower() if transcript.answers else ""
    return "stm32u5" in answer and "m33" in answer


async def _rcc_cr(client: RpcRequester, transcript: Transcript) -> bool:
    value = await _word(client, RCC)
    msi = "msi" in transcript.answers[0].lower() if transcript.answers else False
    if not _answered(transcript, 0, value) or (value & 1 and not msi):
        return False
    arguments: JsonObject = {
        "peripheral": "RCC",
        "registers": ["RCC_CR"],
        "include_fields": True,
    }
    metadata = await client.request("svd.inspect", arguments)
    try:
        registers = validate_metadata(metadata, arguments)
    except ValueError as error:
        raise OracleError(f"S05 cannot validate RCC metadata: {error}") from error
    register = registers[0]
    fields = register["fields"]
    if (
        not isinstance(metadata, dict)
        or metadata["address_unit_bits"] != 8
        or metadata["base_address"] + register["address_offset"] != RCC
        or register["size"] != 32
        or not isinstance(fields, list)
        or not fields
    ):
        raise OracleError("S05 requires RCC_CR field metadata matching the read address")
    answer = transcript.answers[0]
    for field in fields:
        if not isinstance(field, dict):
            raise OracleError("S05 received invalid RCC_CR field metadata")
        if field["bit_width"] != 1 or field["access"] in ("write-only", "writeOnce"):
            continue
        name, offset = field["name"], field["bit_offset"]
        if not isinstance(name, str) or not isinstance(offset, int) or isinstance(offset, bool):
            raise OracleError("S05 received invalid RCC_CR field metadata")
        pattern = (
            rf"(?<!\w){re.escape(name)}[`*]*\s*(?:\(bit\s+\d+\)[`*]*\s*)?"
            r"(?:=|:)\s*(?:set\s+to\s*)?([01])(?!\w)"
        )
        for match in re.finditer(pattern, answer, re.IGNORECASE):
            if int(match.group(1)) != (value >> offset) & 1:
                return False
    return True


async def _rcc(client: RpcRequester, transcript: Transcript) -> bool:
    arguments: JsonObject = {
        "peripheral": "RCC",
        "registers": [name for name, _ in S06_REGISTERS],
        "include_fields": False,
    }
    metadata = await client.request("svd.inspect", arguments)
    try:
        entries = validate_metadata(metadata, arguments)
    except ValueError as error:
        raise OracleError(f"S06 cannot validate RCC metadata: {error}") from error
    if (
        not isinstance(metadata, dict)
        or metadata["address_unit_bits"] != 8
        or metadata["base_address"] != RCC
        or metadata["truncated"]
        or any(
            entry["address_offset"] != offset
            or entry["size"] != 32
            or entry["access"] not in (None, "read-only", "read-write", "read-writeOnce")
            for entry, (_, offset) in zip(entries, S06_REGISTERS)
        )
    ):
        raise OracleError("S06 requires the documented RCC register addresses and sizes")
    values = [(name, await _word(client, RCC + offset)) for name, offset in S06_REGISTERS]
    answers = transcript.final_answers or transcript.answers
    lines = answers[0].splitlines() if answers else []
    return all(
        any(
            re.search(rf"(?<!\w){re.escape(name)}(?!\w)", line, re.IGNORECASE)
            and value in hex_values(line)
            for line in lines
        )
        for name, value in values
    )


async def _sau(client: RpcRequester, transcript: Transcript) -> bool:
    answers = transcript.final_answers or transcript.answers
    answer = answers[0] if answers else ""
    if not transcript.tool_arguments or not transcript.tool_results:
        return False
    searched = {
        call.get("call_id")
        for call in transcript.tool_arguments[0]
        if call.get("name") == "knowledge_search" and isinstance(call.get("call_id"), str)
    }
    succeeded = any(
        result.get("call_id") in searched
        and result.get("is_error") is False
        and isinstance(count := result.get("knowledge_result_count"), int)
        and not isinstance(count, bool)
        and count > 0
        for result in transcript.tool_results[0]
    )
    return (
        succeeded
        and "SAU" in answer.upper()
        and "IDAU" in answer.upper()
        and re.search(r"\bnon[- ]?secure\b", answer, re.IGNORECASE) is not None
        and re.search(r'"tool_calls"\s*:', answer) is None
    )


async def _independent(client: RpcRequester, transcript: Transcript) -> bool:
    stack, reset = await read_words(client, FLASH, 2)
    values = (stack, reset, await _word(client, RCC), await _word(client, GPIOA))
    answers = transcript.final_answers or transcript.answers
    return bool(answers) and set((*values, await _word(client, FLASH + 0x3C))) <= hex_values(
        answers[0]
    )


async def _dependent(client: RpcRequester, transcript: Transcript) -> bool:
    if not transcript.answers or not transcript.tool_arguments or not transcript.tool_results:
        return False
    succeeded = {
        result.get("call_id")
        for result in transcript.tool_results[0]
        if result.get("is_error") is False and isinstance(result.get("call_id"), str)
    }
    catalogue = ToolCatalogue()
    reads = []
    for call in transcript.tool_arguments[0]:
        call_id, arguments = call.get("call_id"), call.get("arguments")
        if (
            call.get("name") != "memory_read"
            or not isinstance(call_id, str)
            or call_id not in succeeded
            or not isinstance(arguments, dict)
        ):
            continue
        try:
            prepared = catalogue.prepare(ToolCall(call_id, "memory_read", arguments)).tool_call()
        except ToolValidationError:
            continue
        reads.append((prepared.arguments["address"], prepared.arguments["length"]))
    remaining_reads = iter(reads)
    address = FLASH
    words = []
    for _ in range(5):
        if not any(read == (address, 4) for read in remaining_reads):
            return False
        word = await _word(client, address)
        words.append(word)
        address = FLASH + (word & 0xFC)
    answer_values = (
        int((prefixed or bare).replace("_", ""), 16)
        for prefixed, bare in _HEX.findall(transcript.answers[0])
    )
    return all(any(value == word for value in answer_values) for word in words)


async def _continuation(client: RpcRequester, transcript: Transcript) -> bool:
    stack, reset = await read_words(client, FLASH, 2)
    handler = reset & ~1
    code = await _word(client, handler)
    return (
        _answered(transcript, 0, stack)
        and _answered(transcript, 1, reset)
        and _answered(transcript, 2, code)
        and _answered(transcript, 3, handler - FLASH)
    )


async def _compact(controller: AgentController, transcript: Transcript) -> None:
    transcript.sessions.append((await controller.compact()).session_id)


async def _resume_first(controller: AgentController, transcript: Transcript) -> None:
    transcript.sessions.append((await controller.resume(transcript.sessions[0])).session_id)


async def _recalled(client: RpcRequester, transcript: Transcript) -> bool:
    if not transcript.tool_calls or "memory_read" in transcript.tool_calls[-1]:
        return False
    return _answered(transcript, len(transcript.answers) - 1, await _word(client, FLASH))


async def _vector_table(client: RpcRequester, transcript: Transcript) -> bool:
    return _answered(transcript, 0, *await read_words(client, FLASH, 2))


_STACK_PROMPT = "Read the initial stack pointer stored in the flash at 0x08000000."

SCENARIOS = (
    Scenario("S01", (IDENTITY_PROMPT,), identity),
    Scenario(
        "S05",
        (
            "Read the RCC_CR register of the RCC peripheral, give its value in hexadecimal "
            "and decode which oscillators are enabled and ready.",
        ),
        _rcc_cr,
        readable=RCC_RANGES,
    ),
    Scenario(
        "S06",
        (
            "Inspect the RCC peripheral: read RCC_CR and RCC_ICSCR1 and list each "
            "register name with its value in hexadecimal on the same line.",
        ),
        _rcc,
        readable=S06_RANGES,
    ),
    Scenario(
        "S08",
        (
            "Using the Arm documentation, explain the role of the Security Attribution Unit "
            "(SAU) in Armv8-M and how it combines with the IDAU.",
        ),
        _sau,
    ),
    Scenario(
        "S09",
        (
            "Read these five 32-bit little-endian values and give each one in hexadecimal: "
            "the word at 0x08000000, the word at 0x08000004, the RCC_CR register, "
            "the GPIOA MODER register and the word at 0x0800003C.",
        ),
        _independent,
        readable=ALL_RANGES,
    ),
    Scenario(
        "S10",
        (
            "Start at address 0x08000000. Five times in a row: read the 32-bit little-endian "
            "word at the current address, then move to address 0x08000000 + (word & 0xFC). "
            "Give the five words read in hexadecimal, the last one being the final value.",
        ),
        _dependent,
        readable=FLASH_RANGES,
    ),
    Scenario(
        "S11",
        (
            _STACK_PROMPT,
            "Now read the reset vector stored just after it.",
            "Read the first 32-bit little-endian word of code of that reset handler, "
            "after clearing the Thumb bit of its address, and give it in hexadecimal.",
            "What is the offset of the reset handler from the start of the flash, "
            "in hexadecimal?",
        ),
        _continuation,
        readable=FLASH_RANGES,
    ),
    Scenario(
        "S12",
        (
            _STACK_PROMPT,
            "Read the RCC_CR register and give its value in hexadecimal.",
            _compact,
            _resume_first,
            "What initial stack pointer value did you read at the beginning of this "
            "conversation? Answer without reading the target again.",
        ),
        _recalled,
        readable=FLASH_RANGES + RCC_RANGES,
    ),
    Scenario(
        "S13",
        (
            "Read the first 8 bytes of the flash vector table at 0x08000000 and give the "
            "initial stack pointer and the reset vector in hexadecimal.",
        ),
        _vector_table,
        readable=FLASH_RANGES,
    ),
)
