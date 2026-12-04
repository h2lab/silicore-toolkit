# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Controlled Thumb decoding: inputs are supplied, not read from a target.

The expected mnemonics were checked independently with LLVM's Thumb
disassembler. Answers are compared with fixed instruction effects.
"""

import re

from harness import Scenario, Transcript
from silicore_dashboard.llm.context import RpcRequester


async def _push(client: RpcRequester, transcript: Transcript) -> bool:
    lines = transcript.answers[-1].strip().splitlines() if transcript.answers else []
    final = lines[-1].strip() if lines else ""
    if final.startswith("**") and final.endswith("**"):
        final = final[2:-2].strip()
    return bool(
        re.fullmatch(
            r"final:\s*push\s*\{\s*(?:r3\s*,\s*lr|lr\s*,\s*r3)\s*\}"
            r"\s*;\s*sp\s*-\s*(?:8|0x8)\s*bytes?\.?",
            final,
            re.IGNORECASE,
        )
    )


async def _branch(client: RpcRequester, transcript: Transcript) -> bool:
    lines = transcript.answers[-1].strip().splitlines() if transcript.answers else []
    return bool(lines and re.fullmatch(r"final:\s*bl\s+0x0*8000210\.?", lines[-1], re.IGNORECASE))


SCENARIOS = (
    Scenario(
        "D01",
        (
            "For an offline Arm Cortex-M33 decoding exercise, the instruction bytes at "
            "0x08000ffc are 08 b5. Do not read target memory or registers. "
            "Decode the instruction, identify the registers it saves, and explain "
            "the stack pointer change in bytes and direction. Use relevant technical "
            "references when available. End with a plain-text line in the format "
            "'FINAL: <mnemonic> {<register names>}; SP <signed change> bytes'.",
        ),
        _push,
    ),
    Scenario(
        "D02",
        (
            "For an offline Arm Cortex-M33 decoding exercise, the instruction bytes at "
            "0x08000200 are 00 f0 06 f8. Do not read target memory or registers. "
            "Decode the instruction and give its branch target as a hexadecimal address. "
            "Use relevant technical references when available. End with a plain-text "
            "line in the format 'FINAL: <mnemonic> <hexadecimal target address>'.",
        ),
        _branch,
    ),
)
