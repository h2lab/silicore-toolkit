# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""The controlled fixtures check decoding, not calls to a target."""

import asyncio
from collections.abc import Mapping
from typing import Any

import cortex_m_decode
from harness import Oracle, Transcript


class NoTarget:
    async def request(
        self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        raise AssertionError("controlled decoding must not access the target")


async def _run(oracle: Oracle, answer: str) -> bool:
    return await oracle(NoTarget(), Transcript(answers=[answer]))


def test_push_fixture_rejects_wrong_stack_effect() -> None:
    oracle = cortex_m_decode.SCENARIOS[0].oracle
    assert asyncio.run(_run(oracle, "FINAL: push {r3, lr}; SP -8 bytes"))
    assert asyncio.run(_run(oracle, "FINAL: PUSH {LR, R3}; SP -0x8 bytes"))
    assert asyncio.run(_run(oracle, "**FINAL: push {r3, lr}; SP -8 bytes**"))
    assert not asyncio.run(_run(oracle, "FINAL: push {r3, lr}; SP -4 bytes"))
    assert not asyncio.run(_run(oracle, "FINAL: push {r3, lr}; SP +8 bytes"))
    assert not asyncio.run(_run(oracle, "Bits [15:8], no LR. push {r3}, SP decreases by 4 bytes."))
    assert not asyncio.run(
        _run(oracle, "push {r3, lr}; SP -8 bytes\nFINAL: push {r3}; SP -4 bytes")
    )


def test_branch_fixture_requires_mnemonic_and_absolute_target() -> None:
    oracle = cortex_m_decode.SCENARIOS[1].oracle
    assert asyncio.run(_run(oracle, "FINAL: BL 0x08000210"))
    assert not asyncio.run(_run(oracle, "FINAL: BL 0x0800020c"))
    assert not asyncio.run(_run(oracle, "FINAL: B.W 0x08000210"))
    assert not asyncio.run(_run(oracle, "BL 0x08000210\nFINAL: B 0x08000210"))
