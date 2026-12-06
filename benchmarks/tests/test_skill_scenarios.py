# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Check the skill-relevant oracles against independent target observations."""

import asyncio
from collections.abc import Mapping
from typing import Any

import pytest

import cortex_m_skills
from harness import Oracle, OracleError, Transcript
from silicore_dashboard.llm.contracts import JsonObject
from tests.test_scenarios import Target as ScenarioTarget


class Target:
    def __init__(self, instruction: str = "08b5") -> None:
        self.instruction = instruction

    async def request(
        self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        if method == "svd.inspect":
            return await ScenarioTarget().request(method, params, timeout)
        assert method == "mi.execute" and params is not None
        command = params["command"]
        if command == "-data-read-memory-bytes 0x8000ffc 2":
            contents = self.instruction
        elif command == "-data-read-memory-bytes 0x46020c00 4":
            contents = "35000000"
        else:
            raise AssertionError(command)
        return {"class": "done", "record": f'done,memory=[{{contents="{contents}"}}]'}


async def _run(oracle: Oracle, target: Target, transcript: Transcript) -> bool:
    return await oracle(target, transcript)


def test_push_oracle_checks_instruction_and_memory_read() -> None:
    oracle = cortex_m_skills.SCENARIOS[0].oracle
    answer = "FINAL: PUSH {r3, lr}; SP -8 bytes"
    read: list[list[JsonObject]] = [
        [
            {
                "call_id": "read",
                "name": "memory_read",
                "arguments": {"address": "0x08000ffc", "length": 2},
            }
        ]
    ]
    results: list[list[JsonObject]] = [[{"call_id": "read", "is_error": False}]]
    transcript = Transcript(answers=[answer], tool_arguments=read, tool_results=results)
    assert asyncio.run(_run(oracle, Target(), transcript))
    assert not asyncio.run(_run(oracle, Target(), Transcript(answers=[answer], tool_calls=[[]])))
    assert not asyncio.run(
        _run(oracle, Target(), Transcript(answers=[answer], tool_arguments=read))
    )
    assert not asyncio.run(
        _run(
            oracle,
            Target(),
            Transcript(
                answers=[answer.replace("-8", "+8")], tool_arguments=read, tool_results=results
            ),
        )
    )
    with pytest.raises(OracleError, match="fixture changed"):
        asyncio.run(_run(oracle, Target("0000"), transcript))


def test_rcc_oracle_requires_live_read_and_knowledge_search() -> None:
    oracle = cortex_m_skills.SCENARIOS[1].oracle
    answer = "RCC_CR = 0x35; MSI is enabled."
    assert asyncio.run(
        _run(
            oracle,
            Target(),
            Transcript(answers=[answer], tool_calls=[["memory_read", "knowledge_search"]]),
        )
    )
    assert not asyncio.run(
        _run(oracle, Target(), Transcript(answers=[answer], tool_calls=[["memory_read"]]))
    )
    assert not asyncio.run(
        _run(
            oracle,
            Target(),
            Transcript(
                answers=["RCC_CR = 0x34 MSI"], tool_calls=[["memory_read", "knowledge_search"]]
            ),
        )
    )
