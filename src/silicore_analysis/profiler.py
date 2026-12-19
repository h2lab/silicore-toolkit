# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Provider- and vendor-neutral interpretation of correlated hardware activity."""

from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
import re
from typing import Literal

from .correlation import FirmwareHardwareProfile, FunctionHardwareProfile, MmioAccess
from .model import FirmwareAnalysis

_Confidence = Literal["high", "medium", "low"]
_Decision = Literal["recognized", "suggestion", "not_identified"]
_Operation = Literal["read", "write", "read_write"] | None
_FUNCTION_NAME = re.compile(r"[a-z][a-z0-9_]{0,127}\Z")


class NameApplicationError(ValueError):
    """A proposed name cannot be safely applied or restored."""


@dataclass(frozen=True)
class HardwareRecognitionRule:
    """Declarative register-pattern rule consumed by the hardware profiler."""

    rule_id: str
    peripheral_patterns: tuple[str, ...]
    required_register_groups: tuple[tuple[str, ...], ...]
    required_operation: _Operation
    minimum_accesses: int
    name_template: str
    role: str


@dataclass(frozen=True)
class HardwareRuleSet:
    """Vendor knowledge supplied to, but not embedded in, the analysis engine."""

    skill_id: str
    device_patterns: tuple[str, ...]
    rules: tuple[HardwareRecognitionRule, ...]


@dataclass(frozen=True)
class FunctionNameProposal:
    """One evidence-backed hardware role and candidate function name."""

    rule_id: str
    decision: Literal["recognized", "suggestion"]
    suggested_name: str
    role: str
    confidence: _Confidence
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class FunctionHardwareAssessment:
    """Hardware sequence, related functions and interpretations for one function."""

    function_start: int
    original_name: str
    status: _Decision
    sequence: tuple[MmioAccess, ...]
    related_functions: tuple[str, ...]
    proposals: tuple[FunctionNameProposal, ...]


@dataclass(frozen=True)
class NameAnnotation:
    """Reversible record of an explicitly applied function-name proposal."""

    image_id: str
    analysis_sha256: str
    function_address: int
    original_name: str
    applied_name: str
    proposal: FunctionNameProposal


def _matches(pattern: str, value: str) -> bool:
    return fnmatchcase(value.casefold(), pattern.casefold())


def _normal_name(value: str) -> str:
    normalized = re.sub(r"[^a-z0-9]+", "_", value.casefold()).strip("_")
    return normalized or "peripheral"


def _device_matches(device_name: str, patterns: tuple[str, ...]) -> bool:
    return any(_matches(pattern, device_name) for pattern in patterns)


def _rule_proposal(
    rule: HardwareRecognitionRule, peripheral: str, accesses: tuple[MmioAccess, ...]
) -> FunctionNameProposal | None:
    if not any(_matches(pattern, peripheral) for pattern in rule.peripheral_patterns):
        return None

    eligible = tuple(
        access
        for access in accesses
        if rule.required_operation is None or access.operation == rule.required_operation
    )
    register_names = tuple(dict.fromkeys(access.register_name for access in eligible))
    if len(eligible) < rule.minimum_accesses:
        return None
    if any(
        not any(_matches(pattern, register) for pattern in group for register in register_names)
        for group in rule.required_register_groups
    ):
        return None

    matched_registers = tuple(
        dict.fromkeys(
            register
            for group in rule.required_register_groups
            for register in register_names
            if any(_matches(pattern, register) for pattern in group)
        )
    )
    confidence: _Confidence = (
        "high" if len(eligible) >= 3 and len(matched_registers) >= 3 else "medium"
    )
    decision: Literal["recognized", "suggestion"] = (
        "recognized" if confidence == "high" else "suggestion"
    )
    candidate_name = rule.name_template.replace("{peripheral_lower}", _normal_name(peripheral))
    if _FUNCTION_NAME.fullmatch(candidate_name) is None:
        return None
    operations = tuple(dict.fromkeys(access.operation for access in eligible))
    evidence = [
        f"matched {len(eligible)} {rule.required_operation or 'read/write'} access(es) "
        f"on {peripheral}",
        f"matched registers: {', '.join(matched_registers)}",
        f"observed operations: {', '.join(operations)}",
        "matched SVD accesses: "
        + ", ".join(
            f"{access.register_name}@0x{access.instruction_address:x}" for access in eligible
        ),
    ]
    fields = tuple(
        dict.fromkeys(field.name for access in eligible for field in access.field_candidates)
    )
    if fields:
        evidence.append(f"candidate fields: {', '.join(fields)}")
    snapshot_reads = tuple(
        dict.fromkeys(
            f"0x{read.address:x}=0x{read.value:x}"
            for access in eligible
            if access.reconstruction is not None
            for read in access.reconstruction.snapshot_reads
        )
    )
    if snapshot_reads:
        evidence.append(
            "reconstruction snapshot reads (address provenance, not MMIO data values): "
            + ", ".join(snapshot_reads)
        )
    return FunctionNameProposal(
        rule.rule_id,
        decision,
        candidate_name,
        rule.role,
        confidence,
        tuple(evidence),
    )


def _assess_function(
    function: FunctionHardwareProfile,
    related_functions: tuple[str, ...],
    rule_set: HardwareRuleSet,
) -> FunctionHardwareAssessment:
    sequence = tuple(sorted(function.accesses, key=lambda access: access.instruction_address))
    proposals: list[FunctionNameProposal] = []
    for activity in function.peripheral_activity:
        accesses = tuple(
            access for access in sequence if access.peripheral_name == activity.peripheral_name
        )
        for rule in rule_set.rules:
            proposal = _rule_proposal(rule, activity.peripheral_name, accesses)
            if proposal is not None:
                if related_functions:
                    proposal = replace(
                        proposal,
                        evidence=proposal.evidence
                        + (
                            f"related functions observed in call graph: {', '.join(related_functions)}",
                        ),
                    )
                proposals.append(proposal)
    proposals.sort(
        key=lambda proposal: (
            proposal.decision != "recognized",
            proposal.confidence != "high",
            proposal.rule_id,
            proposal.suggested_name,
        )
    )
    status: _Decision = (
        "recognized"
        if any(proposal.decision == "recognized" for proposal in proposals)
        else "suggestion" if proposals else "not_identified"
    )
    return FunctionHardwareAssessment(
        function.function_start,
        function.function_name,
        status,
        sequence,
        related_functions,
        tuple(proposals),
    )


def profile_hardware_functions(
    analysis: FirmwareAnalysis,
    hardware_profile: FirmwareHardwareProfile,
    rule_set: HardwareRuleSet,
) -> tuple[FunctionHardwareAssessment, ...]:
    """Build per-function hardware profiles and names from explicit recognition rules.

    Parameters
    ----------
    analysis : FirmwareAnalysis
        Provider-neutral function and call evidence.
    hardware_profile : FirmwareHardwareProfile
        SVD-correlated register accesses for the same analysis.
    rule_set : HardwareRuleSet
        Optional manufacturer knowledge loaded by the caller.

    Returns
    -------
    tuple[FunctionHardwareAssessment, ...]
        Function profiles, candidates, evidence and explicit unknown results.

    Raises
    ------
    ValueError
        If the profile does not belong to the analysis or the rule-set identity is invalid.
    """
    if (
        hardware_profile.image_id != analysis.image_id
        or hardware_profile.sha256 != analysis.sha256
        or hardware_profile.provider != analysis.provider
    ):
        raise ValueError("hardware profile does not belong to the supplied firmware analysis")
    if not rule_set.skill_id or not rule_set.rules:
        raise ValueError("hardware rule set must have an identifier and at least one rule")
    if not _device_matches(hardware_profile.svd_device, rule_set.device_patterns):
        return tuple(
            FunctionHardwareAssessment(
                function.function_start,
                function.function_name,
                "not_identified",
                tuple(sorted(function.accesses, key=lambda access: access.instruction_address)),
                (),
                (),
            )
            for function in hardware_profile.functions
        )

    names = {function.start: function.name for function in analysis.functions}
    incoming: dict[int, set[str]] = {}
    for caller in analysis.functions:
        for call in caller.calls:
            if call.target in names:
                incoming.setdefault(call.target, set()).add(caller.name)
    analysis_functions = {function.start: function for function in analysis.functions}
    assessments: list[FunctionHardwareAssessment] = []
    for function_profile in hardware_profile.functions:
        function = analysis_functions.get(function_profile.function_start)
        if function is None:
            raise ValueError("hardware profile contains a function absent from the analysis")
        related = {
            call.target_name or names.get(call.target, f"0x{call.target:x}")
            for call in function.calls
        }
        related.update(incoming.get(function.start, set()))
        assessments.append(_assess_function(function_profile, tuple(sorted(related)), rule_set))
    return tuple(assessments)


def apply_name_proposals(
    analysis: FirmwareAnalysis,
    assessments: tuple[FunctionHardwareAssessment, ...],
    function_addresses: tuple[int, ...],
) -> tuple[FirmwareAnalysis, tuple[NameAnnotation, ...]]:
    """Apply selected top-ranked suggestions to an immutable analysis snapshot.

    The returned annotations preserve each original name for an exact rollback.
    This does not write to Ghidra or alter the saved provider result.
    """
    if not function_addresses or len(set(function_addresses)) != len(function_addresses):
        raise NameApplicationError("select one or more distinct function addresses")
    assessment_by_address = {item.function_start: item for item in assessments}
    functions = {item.start: item for item in analysis.functions}
    replacements: dict[int, str] = {}
    annotations: list[NameAnnotation] = []
    for address in function_addresses:
        function = functions.get(address)
        assessment = assessment_by_address.get(address)
        if function is None or assessment is None:
            raise NameApplicationError(f"no profiled function starts at 0x{address:x}")
        if assessment.original_name != function.name or not assessment.proposals:
            raise NameApplicationError(f"function at 0x{address:x} has no applicable proposal")
        proposal = assessment.proposals[0]
        replacements[address] = proposal.suggested_name
        annotations.append(
            NameAnnotation(
                analysis.image_id,
                analysis.sha256,
                address,
                function.name,
                proposal.suggested_name,
                proposal,
            )
        )
    updated = replace(
        analysis,
        functions=tuple(
            replace(function, name=replacements.get(function.start, function.name))
            for function in analysis.functions
        ),
    )
    return updated, tuple(annotations)


def restore_name_proposals(
    analysis: FirmwareAnalysis, annotations: tuple[NameAnnotation, ...]
) -> FirmwareAnalysis:
    """Restore original names only when the image and applied names still match."""
    replacements: dict[int, str] = {}
    functions = {item.start: item for item in analysis.functions}
    for annotation in annotations:
        if (
            annotation.image_id != analysis.image_id
            or annotation.analysis_sha256 != analysis.sha256
        ):
            raise NameApplicationError("name annotations belong to a different firmware analysis")
        function = functions.get(annotation.function_address)
        if function is None or function.name != annotation.applied_name:
            raise NameApplicationError(
                f"function at 0x{annotation.function_address:x} changed after annotation"
            )
        if annotation.function_address in replacements:
            raise NameApplicationError("name annotations contain duplicate function addresses")
        replacements[annotation.function_address] = annotation.original_name
    return replace(
        analysis,
        functions=tuple(
            replace(function, name=replacements.get(function.start, function.name))
            for function in analysis.functions
        ),
    )
