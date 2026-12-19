# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Tests for provider-neutral hardware interpretation and reversible naming."""

from dataclasses import replace

import pytest

from silicore_analysis import (
    FirmwareAnalysis,
    FirmwareHardwareProfile,
    FunctionAnalysis,
    FunctionHardwareProfile,
    HardwareRecognitionRule,
    HardwareRuleSet,
    MmioAccess,
    NameApplicationError,
    PeripheralActivityProfile,
    ProgramInfo,
    apply_name_proposals,
    profile_hardware_functions,
    restore_name_proposals,
)
from silicore_analysis.model import CallReference

_FUNCTION_ADDRESS = 0x08001000
_DIGEST = "a" * 64


def _fixture() -> tuple[FirmwareAnalysis, FirmwareHardwareProfile, HardwareRuleSet]:
    analysis = FirmwareAnalysis(
        "fixture",
        "image-id",
        _DIGEST,
        ProgramInfo("firmware", "ELF", "ARM:LE:32:v7", "default", "little", 0x08000000),
        (
            FunctionAnalysis(
                _FUNCTION_ADDRESS,
                _FUNCTION_ADDRESS + 8,
                "FUN_08001000",
                (),
                (),
                (),
                (),
            ),
            FunctionAnalysis(
                0x08002000,
                0x08002004,
                "SystemInit",
                (),
                (),
                (CallReference(0x08002000, _FUNCTION_ADDRESS, "FUN_08001000"),),
                (),
            ),
        ),
    )
    accesses = tuple(
        MmioAccess(
            instruction_address=_FUNCTION_ADDRESS + offset,
            address=0x48000000 + offset,
            operation="write",
            reference_kind="WRITE",
            peripheral_name="GPIOA",
            register_name=register,
            register_address=0x48000000 + offset,
            register_offset=0,
            field_candidates=(),
            confidence="high",
            evidence=("provider reference", "SVD register match"),
        )
        for offset, register in ((0, "MODER"), (2, "OTYPER"), (4, "PUPDR"))
    )
    profile = FirmwareHardwareProfile(
        1,
        "image-id",
        _DIGEST,
        "fixture",
        "STM32Example",
        (
            FunctionHardwareProfile(
                _FUNCTION_ADDRESS,
                "FUN_08001000",
                accesses,
                (PeripheralActivityProfile("GPIOA", ("MODER", "OTYPER", "PUPDR"), 0, 3, 0, 0),),
            ),
            FunctionHardwareProfile(0x08002000, "SystemInit", (), ()),
        ),
        (),
    )
    rules = HardwareRuleSet(
        "stm32",
        ("STM32*",),
        (
            HardwareRecognitionRule(
                "gpio-configuration",
                ("GPIO*",),
                (("MODER",), ("OTYPER", "OSPEEDR", "PUPDR", "AFR*")),
                "write",
                2,
                "configure_{peripheral_lower}",
                "configures GPIO mode and output characteristics",
            ),
        ),
    )
    return analysis, profile, rules


def test_profiler_builds_evidence_backed_recognition_and_call_relations() -> None:
    analysis, profile, rules = _fixture()

    assessments = profile_hardware_functions(analysis, profile, rules)

    assert assessments[0].status == "recognized"
    assert assessments[0].original_name == "FUN_08001000"
    assert assessments[0].proposals[0].suggested_name == "configure_gpioa"
    assert assessments[0].proposals[0].confidence == "high"
    assert assessments[0].related_functions == ("SystemInit",)
    assert tuple(access.register_name for access in assessments[0].sequence) == (
        "MODER",
        "OTYPER",
        "PUPDR",
    )
    assert assessments[1].status == "not_identified"
    assert assessments[1].proposals == ()


def test_profiler_does_not_apply_manufacturer_rules_to_another_device() -> None:
    analysis, profile, rules = _fixture()
    other_device = FirmwareHardwareProfile(
        profile.schema_version,
        profile.image_id,
        profile.sha256,
        profile.provider,
        "ExampleDevice",
        profile.functions,
        profile.unmatched_references,
    )

    assessments = profile_hardware_functions(analysis, other_device, rules)

    assert all(item.status == "not_identified" and not item.proposals for item in assessments)


def test_applied_names_preserve_originals_and_restore_exactly() -> None:
    analysis, profile, rules = _fixture()
    assessments = profile_hardware_functions(analysis, profile, rules)

    renamed, annotations = apply_name_proposals(analysis, assessments, (_FUNCTION_ADDRESS,))

    assert renamed.functions[0].name == "configure_gpioa"
    assert analysis.functions[0].name == "FUN_08001000"
    assert annotations[0].original_name == "FUN_08001000"
    assert restore_name_proposals(renamed, annotations) == analysis


def test_restore_rejects_names_changed_after_application() -> None:
    analysis, profile, rules = _fixture()
    assessments = profile_hardware_functions(analysis, profile, rules)
    renamed, annotations = apply_name_proposals(analysis, assessments, (_FUNCTION_ADDRESS,))
    changed = replace(
        renamed,
        functions=(
            replace(renamed.functions[0], name="custom_name"),
            renamed.functions[1],
        ),
    )

    with pytest.raises(NameApplicationError, match="changed after annotation"):
        restore_name_proposals(changed, annotations)
