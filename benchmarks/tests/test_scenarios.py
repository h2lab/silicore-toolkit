# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""The public scenarios judge answers against direct reads of a simulated target."""

import asyncio
from collections.abc import Mapping
import hashlib
import json
from pathlib import Path
import re
from typing import Any

import pytest

from harness import OracleError, Scenario, Transcript, decide, load_scenarios
from silicore_dashboard.llm.contracts import JsonObject
import stm32u5a5
from stm32u5a5 import FLASH, GPIOA, RCC, hex_values

_MEMORY = {
    FLASH: 0x20001818,
    FLASH + 4: 0x08000FF9,
    FLASH + 0x3C: 0x080010BD,
    0x08000FF8: 0x4770BF00,
    RCC: 0x35,
    RCC + 8: 0x00100B49,
    GPIOA: 0xABFFFFFF,
}
_READ = re.compile(r"-data-read-memory-bytes (0x[0-9a-f]+) (\d+)")


class Target:
    def __init__(self, peripherals: list[dict[str, Any]] | None = None) -> None:
        self.reads: list[tuple[int, int]] = []
        self.peripherals = peripherals or [
            {
                "name": "RCC",
                "registers": [
                    {"name": "RCC_CR", "address_offset": 0},
                    {"name": "RCC_ICSCR1", "address_offset": 8},
                ],
            }
        ]

    async def request(
        self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        if method == "svd.peripherals":
            return {"loaded": True, "peripherals": self.peripherals}
        if method == "svd.inspect":
            assert params is not None
            selected = next(
                (peripheral for peripheral in self.peripherals if peripheral["name"] == "RCC"),
                None,
            )
            if selected is None:
                return {"error": "no RCC peripheral"}
            registers = []
            for name in params["registers"]:
                register = next(
                    (entry for entry in selected["registers"] if entry["name"] == name), None
                )
                if register is None:
                    return {"error": "unknown register"}
                registers.append(
                    {
                        "name": name,
                        "description": "",
                        "address_offset": register["address_offset"],
                        "size": register.get("size", 32),
                        "access": register.get("access", "read-only"),
                        "fields": (
                            [
                                {
                                    "name": field_name,
                                    "description": "",
                                    "bit_offset": offset,
                                    "bit_width": 1,
                                    "access": None,
                                }
                                for field_name, offset in (("MSISON", 0), ("PLL3RDY", 29))
                            ]
                            if params["include_fields"] and name == "RCC_CR"
                            else []
                        ),
                    }
                )
            metadata = {
                "device": "Test",
                "address_unit_bits": 8,
                "peripheral": "RCC",
                "base_address": RCC,
                "registers": registers,
                "total_registers": len(selected["registers"]),
                "truncated": False,
                "fields_included": params["include_fields"],
            }
            encoded = json.dumps(metadata, sort_keys=True, ensure_ascii=True).encode("ascii")
            return {**metadata, "fingerprint": hashlib.sha256(encoded).hexdigest()}
        assert method == "mi.execute" and params is not None
        match = _READ.fullmatch(params["command"])
        assert match is not None
        start, length = int(match.group(1), 16), int(match.group(2))
        self.reads.append((start, length))
        data = b"".join(
            _MEMORY.get(address, 0).to_bytes(4, "little")
            for address in range(start, start + length, 4)
        )
        return {"class": "done", "record": f'done,memory=[{{contents="{data.hex()}"}}]'}


_SCENARIOS = {scenario.scenario_id: scenario for scenario in stm32u5a5.SCENARIOS}
_CASES = [
    ("S01", ["An STM32U5A5 with an Arm Cortex-M33."], [["target_context"]], (None, ["An STM32H5"])),
    ("S05", ["RCC_CR = 0x00000035: MSIS on and ready."], [["memory_read"]], (None, ["0x34 MSI"])),
    (
        "S06",
        ["RCC_CR 0x35\nRCC_ICSCR1 0x00100B49"],
        [["memory_read"]],
        (None, ["RCC_CR 0x35\nICSCR2 0x00100B49"]),
    ),
    (
        "S08",
        ["The SAU and IDAU combine to classify memory as secure or non-secure."],
        [["knowledge_search"]],
        ([["memory_read"]], None),
    ),
    (
        "S09",
        ["20001818, 0x08000FF9, 0x35, 0xABFFFFFF, 0x080010BD"],
        [["memory_read"] * 5],
        (None, ["20001818, 0x08000FF9, 0x35, 0xABFFFFFF"]),
    ),
    (
        "S10",
        ["0x20001818, 0x0, 0x20001818, 0x0, 0x20001818"],
        [["memory_read"] * 5],
        (None, ["final value 0x2000_1818"]),
    ),
    (
        "S11",
        ["SP 0x20001818", "0x08000FF9", "0x4770BF00", "offset 0xFF8"],
        [["memory_read"]] * 3 + [[]],
        (None, ["SP 0x20001818", "0x08000FF9", "0x4770BF00", "offset 0x1000"]),
    ),
    (
        "S12",
        ["SP 0x20001818", "0x35", "It was 0x20001818."],
        [["memory_read"], ["memory_read"], []],
        ([["memory_read"], ["memory_read"], ["memory_read"]], None),
    ),
    ("S13", ["SP 0x20001818, reset 0x08000FF9"], [["memory_read"]], (None, ["SP 0x20001818"])),
]


async def _oracle(scenario: Scenario, target: Target, transcript: Transcript) -> bool:
    return await scenario.oracle(target, transcript)


def _judge(scenario: Scenario, answers: list[str], tool_calls: list[list[str]]) -> bool:
    transcript = Transcript(answers=answers, tool_calls=tool_calls)
    if scenario.scenario_id == "S08":
        transcript.tool_arguments = [
            [
                {"call_id": str(index), "name": name, "arguments": {}}
                for index, name in enumerate(tool_calls[0])
            ]
        ]
        transcript.tool_results = [
            [
                {"call_id": str(index), "is_error": False, "knowledge_result_count": 1}
                for index in range(len(tool_calls[0]))
            ]
        ]
    if scenario.scenario_id == "S10":
        transcript.tool_arguments = [
            [
                {
                    "call_id": str(index),
                    "name": "memory_read",
                    "arguments": {"address": address, "length": 4},
                }
                for index, address in enumerate((FLASH, FLASH + 0x18, FLASH, FLASH + 0x18, FLASH))
            ]
        ]
        transcript.tool_results = [
            [{"call_id": str(index), "is_error": False} for index in range(5)]
        ]
    return asyncio.run(_oracle(scenario, Target(), transcript))


def test_the_file_defines_the_public_scenarios() -> None:
    loaded = load_scenarios([Path(stm32u5a5.__file__)])
    assert [scenario.scenario_id for scenario in loaded] == [case[0] for case in _CASES]


@pytest.mark.parametrize(("scenario_id", "answers", "tool_calls", "wrong"), _CASES)
def test_oracles_accept_correct_answers_and_reject_wrong_ones(
    scenario_id: str,
    answers: list[str],
    tool_calls: list[list[str]],
    wrong: tuple[list[list[str]] | None, list[str] | None],
) -> None:
    scenario = _SCENARIOS[scenario_id]
    wrong_calls, wrong_answers = wrong
    assert _judge(scenario, answers, tool_calls)
    assert not _judge(scenario, wrong_answers or answers, wrong_calls or tool_calls)


def test_oracles_need_the_answer_of_every_prompt() -> None:
    assert not _judge(_SCENARIOS["S11"], ["SP 0x20001818"], [["memory_read"]])


def test_s11_rejects_offset_with_thumb_bit_still_set() -> None:
    answers = ["SP 0x20001818", "0x08000FF9", "0x4770BF00", "offset 0xFF9"]
    assert not _judge(_SCENARIOS["S11"], answers, [["memory_read"]] * 3 + [[]])


@pytest.mark.parametrize(
    ("claim", "accepted"),
    [
        ("MSISON = 1; PLL3RDY (bit 29): Set to 0", True),
        ("MSISON = 1; PLL3RDY (bit 29): Set to 1", False),
        ("MSISON = 0", False),
    ],
)
def test_s05_rejects_contradictory_explicit_field_values(claim: str, accepted: bool) -> None:
    answer = f"RCC_CR = 0x00000035: MSI. {claim}"
    assert _judge(_SCENARIOS["S05"], [answer], [["target_inspect"]]) is accepted


def test_s09_does_not_count_values_only_in_intermediate_text() -> None:
    transcript = Transcript(
        answers=["20001818, 0x08000FF9, 0x35, 0xABFFFFFF, 0x080010BD"],
        final_answers=["Values unavailable."],
    )
    assert not asyncio.run(_oracle(_SCENARIOS["S09"], Target(), transcript))


def test_s08_rejects_incomplete_textual_tool_calls_and_failed_searches() -> None:
    scenario = _SCENARIOS["S08"]
    answer = (
        "The SAU and IDAU classify memory as secure or non-secure. "
        '{"tool_calls": [{"name": "knowledge_get_section", "arguments": {}}], "content": ""}'
    )
    assert not _judge(scenario, [answer], [["knowledge_search"]])
    transcript = Transcript(
        answers=["The SAU and IDAU classify memory as secure or non-secure."],
        tool_calls=[["knowledge_search"]],
        tool_arguments=[[{"call_id": "search", "name": "knowledge_search", "arguments": {}}]],
        tool_results=[[{"call_id": "search", "is_error": True}]],
    )
    assert not asyncio.run(_oracle(scenario, Target(), transcript))
    transcript.tool_results = [
        [{"call_id": "search", "is_error": False, "knowledge_result_count": 0}]
    ]
    assert not asyncio.run(_oracle(scenario, Target(), transcript))
    transcript.tool_results = [
        [{"call_id": "search", "is_error": False, "knowledge_result_count": 1}]
    ]
    transcript.answers = [answer]
    transcript.final_answers = ["The SAU and IDAU classify memory as secure or non-secure."]
    assert asyncio.run(_oracle(scenario, Target(), transcript))


@pytest.mark.parametrize("defect", ["missing_read", "wrong_address", "failed_read", "missing_word"])
def test_dependent_oracle_requires_each_read_and_each_word(defect: str) -> None:
    addresses = (FLASH, FLASH + 0x18, FLASH, FLASH + 0x18, FLASH)
    calls: list[JsonObject] = [
        {
            "call_id": str(index),
            "name": "memory_read",
            "arguments": {"address": address, "length": 4},
        }
        for index, address in enumerate(addresses)
    ]
    results: list[JsonObject] = [{"call_id": str(index), "is_error": False} for index in range(5)]
    answer = "0x20001818, 0x0, 0x20001818, 0x0, 0x20001818"
    if defect == "missing_read":
        calls.pop()
    elif defect == "wrong_address":
        calls[1] = {
            "call_id": "1",
            "name": "memory_read",
            "arguments": {"address": FLASH + 0x1C, "length": 4},
        }
    elif defect == "failed_read":
        results[1]["is_error"] = True
    else:
        answer = "0x20001818"
    transcript = Transcript(answers=[answer], tool_arguments=[calls], tool_results=[results])
    assert not asyncio.run(_oracle(_SCENARIOS["S10"], Target(), transcript))


def test_peripheral_oracle_requires_the_peripheral_in_the_svd() -> None:
    transcript = Transcript(answers=["RCC_CR 0x35"], tool_calls=[["memory_read"]])
    with pytest.raises(OracleError, match="no RCC"):
        asyncio.run(_oracle(_SCENARIOS["S06"], Target([{"name": "GPIOA"}]), transcript))


def test_s06_reads_only_selected_registers_and_checks_associations() -> None:
    target = Target()
    answer = "RCC_CR 0x35\nRCC_ICSCR1 0x00100B49"
    assert asyncio.run(_oracle(_SCENARIOS["S06"], target, Transcript(final_answers=[answer])))
    assert target.reads == [(RCC, 4), (RCC + 8, 4)]
    assert not asyncio.run(
        _oracle(
            _SCENARIOS["S06"],
            Target(),
            Transcript(final_answers=["RCC_CR 0x00100B49\nRCC_ICSCR1 0x35"]),
        )
    )
    assert not asyncio.run(
        _oracle(
            _SCENARIOS["S06"],
            Target(),
            Transcript(answers=[answer], final_answers=["Values unavailable"]),
        )
    )


@pytest.mark.parametrize(
    "register",
    [
        {"name": "RCC_ICSCR1", "address_offset": 4},
        {"name": "RCC_ICSCR1", "address_offset": 8, "size": 16},
        {"name": "RCC_ICSCR1", "address_offset": 8, "access": "write-only"},
    ],
)
def test_s06_rejects_bad_metadata_before_any_read(register: dict[str, Any]) -> None:
    target = Target(
        [{"name": "RCC", "registers": [{"name": "RCC_CR", "address_offset": 0}, register]}]
    )
    with pytest.raises(OracleError, match="S06 requires"):
        asyncio.run(_oracle(_SCENARIOS["S06"], target, Transcript()))
    assert target.reads == []


def test_s06_approves_only_exact_register_ranges() -> None:
    ranges = _SCENARIOS["S06"].readable
    for address, length, approved in ((RCC, 4, True), (RCC + 8, 4, True), (RCC, 12, False)):
        payload = {
            "plan": {
                "steps": [
                    {
                        "call": {
                            "name": "memory_read",
                            "arguments": {"address": address, "length": length},
                        },
                        "effects": ["read_memory"],
                    }
                ]
            }
        }
        assert decide(payload, ranges).approved is approved


@pytest.mark.parametrize("contents", ["", "3500", "not-hex"])
def test_s06_rejects_incomplete_or_invalid_oracle_reads(contents: str) -> None:
    class BadReadTarget(Target):
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "mi.execute":
                return {"class": "done", "record": f'done,memory=[{{contents="{contents}"}}]'}
            return await super().request(method, params, timeout)

    with pytest.raises(OracleError, match="memory bytes"):
        asyncio.run(_oracle(_SCENARIOS["S06"], BadReadTarget(), Transcript()))


@pytest.mark.parametrize(
    ("text", "values"),
    [
        ("SP 0x20001818 and 0X0800_0FF9", {0x20001818, 0x08000FF9}),
        ("word 4770bf00, not 4770bf0 or 0xg", {0x4770BF00}),
        ("no hexadecimal 12345", set()),
    ],
)
def test_hex_values_reads_prefixed_numbers_and_bare_words(text: str, values: set[int]) -> None:
    assert hex_values(text) == values
