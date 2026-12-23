# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Local, snapshot-bound firmware review and annotation persistence."""

from dataclasses import dataclass, replace
from collections.abc import Mapping
import hashlib
import json
from pathlib import Path
from typing import cast
from uuid import uuid4

from silicore_analysis import (
    FirmwareAnalysis,
    FirmwareHardwareProfile,
    FunctionHardwareAssessment,
    IndirectReference,
    MemoryReference,
    correlate_mmio,
    load_svd_device,
    profile_hardware_functions,
)

from .analysis.indirect import indirect_references, load_indirect_result
from .firmware import FirmwareImage
from .llm.contracts import JsonObject, JsonValue
from .llm.firmware_evidence import load_firmware_analysis
from .llm.skills import SkillBrowser


@dataclass(frozen=True)
class ReverseSnapshot:
    """Verified provider result and optional correlation bound to its inputs."""

    image: FirmwareImage
    analysis: FirmwareAnalysis
    result_sha256: str
    svd_path: Path | None
    svd_sha256: str | None
    profile: FirmwareHardwareProfile | None
    assessments: tuple[FunctionHardwareAssessment, ...]
    include_indirect: bool
    indirect_sha256: str | None
    target_context_id: str | None = None
    svd_model_sha256: str | None = None
    reference_sha256: str | None = None
    reference_limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class TargetSvd:
    """Validated server SVD and its target-context identity."""

    device: Mapping[str, object]
    sha256: str
    context_id: str


def load_reverse_snapshot(
    image: FirmwareImage,
    provider: str,
    svd_path: Path | None,
    skills_directory: Path | None,
    include_indirect: bool = False,
    target_svd: TargetSvd | None = None,
    extra_references: tuple[tuple[int, MemoryReference], ...] = (),
    reference_limitations: tuple[str, ...] = (),
) -> ReverseSnapshot:
    """Load verified analysis and, if requested, correlate a local SVD and rules."""
    analysis, result_digest = load_firmware_analysis(image, provider)
    if svd_path is not None and target_svd is not None:
        raise ValueError("choose either a local SVD or the target SVD")
    if svd_path is None and target_svd is None:
        if include_indirect:
            raise ValueError("an SVD is required to include indirect correlations")
        return ReverseSnapshot(image, analysis, result_digest, None, None, None, (), False, None)
    path: Path | None = None
    if target_svd is not None:
        device = target_svd.device
        before = target_svd.sha256
        model_digest = target_svd.sha256
    else:
        assert svd_path is not None
        path = svd_path.expanduser().resolve(strict=True)
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        device = load_svd_device(path)
        encoded = json.dumps(device, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        model_digest = hashlib.sha256(encoded.encode("ascii")).hexdigest()
        after = hashlib.sha256(path.read_bytes()).hexdigest()
        if before != after:
            raise ValueError("SVD changed while loading; retry")
    indirect: tuple[IndirectReference, ...] = ()
    indirect_digest: str | None = None
    if include_indirect:
        document, indirect_digest = load_indirect_result(image, analysis, result_digest)
        indirect = indirect_references(document)
    analysis_for_correlation = analysis
    reference_digest: str | None = None
    if extra_references:
        entries = {function.start: function for function in analysis.functions}
        grouped: dict[int, list[MemoryReference]] = {}
        records: list[tuple[int, int, int, str]] = []
        for address, reference in extra_references:
            function = entries.get(address)
            if function is None or not function.start <= reference.source < function.end:
                raise ValueError("reconstructed reference does not belong to an analyzed function")
            grouped.setdefault(address, []).append(reference)
            records.append((address, reference.source, reference.target, reference.kind))
        reference_digest = hashlib.sha256(
            json.dumps(sorted(records), separators=(",", ":")).encode("ascii")
        ).hexdigest()
        analysis_for_correlation = replace(
            analysis,
            functions=tuple(
                replace(
                    function,
                    memory_references=tuple(
                        dict.fromkeys(
                            (*function.memory_references, *grouped.get(function.start, ()))
                        )
                    ),
                )
                for function in analysis.functions
            ),
        )
    profile = correlate_mmio(analysis_for_correlation, device, indirect)
    assessments: tuple[FunctionHardwareAssessment, ...] = ()
    if skills_directory is not None:
        browser = SkillBrowser(skills_directory)
        assessments = tuple(
            assessment
            for rules in browser.available_hardware_rules()
            for assessment in profile_hardware_functions(analysis, profile, rules)
        )
    return ReverseSnapshot(
        image,
        analysis,
        result_digest,
        path,
        before,
        profile,
        assessments,
        include_indirect,
        indirect_digest,
        target_svd.context_id if target_svd is not None else None,
        model_digest,
        reference_digest,
        reference_limitations,
    )


def _annotation_path(snapshot: ReverseSnapshot) -> Path:
    return (
        snapshot.image.directory / "analysis" / f"{snapshot.analysis.provider}-annotations-v1.json"
    )


def _identity(snapshot: ReverseSnapshot) -> JsonObject:
    result: JsonObject = {
        "image_id": snapshot.analysis.image_id,
        "provider": snapshot.analysis.provider,
        "input_sha256": snapshot.analysis.sha256,
        "analysis_sha256": snapshot.result_sha256,
        "svd_sha256": snapshot.svd_sha256,
        "indirect_sha256": snapshot.indirect_sha256,
    }
    if snapshot.reference_sha256 is not None:
        result["reference_sha256"] = snapshot.reference_sha256
    return result


def read_annotations(snapshot: ReverseSnapshot) -> JsonObject:
    """Read approved annotations only when their evidence snapshot still matches."""
    path = _annotation_path(snapshot)
    if path.is_symlink():
        raise ValueError("annotations file must not be a symbolic link")
    if not path.exists():
        return {"schema_version": 1, "input": _identity(snapshot), "annotations": []}
    try:
        value = json.loads(path.read_bytes())
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot read annotations: {error}") from error
    if (
        not isinstance(value, dict)
        or type(value.get("schema_version")) is not int
        or value.get("schema_version") != 1
        or value.get("input") != _identity(snapshot)
        or not isinstance(value.get("annotations"), list)
    ):
        raise ValueError("annotations are invalid or belong to a different analysis/SVD snapshot")
    seen: set[int] = set()
    names = {function.start: function.name for function in snapshot.analysis.functions}
    for item in value["annotations"]:
        if not isinstance(item, dict):
            raise ValueError("invalid annotation record")
        address = item.get("function_address")
        if (
            isinstance(address, bool)
            or not isinstance(address, int)
            or address in seen
            or names.get(address) != item.get("original_name")
            or not isinstance(item.get("applied_name"), str)
            or not item["applied_name"]
            or not isinstance(item.get("proposal"), dict)
            or item["proposal"].get("suggested_name") != item["applied_name"]
            or not isinstance(item["proposal"].get("rule_id"), str)
            or not isinstance(item["proposal"].get("role"), str)
            or not isinstance(item["proposal"].get("decision"), str)
            or not isinstance(item["proposal"].get("evidence"), list)
            or not all(isinstance(evidence, str) for evidence in item["proposal"]["evidence"])
        ):
            raise ValueError("invalid annotation record or original function name")
        seen.add(address)
    return cast(JsonObject, value)


def verify_reverse_snapshot(snapshot: ReverseSnapshot, target_svd: TargetSvd | None = None) -> None:
    """Reject changed firmware, analysis, SVD or indirect evidence."""
    current, digest = load_firmware_analysis(snapshot.image, snapshot.analysis.provider)
    if current != snapshot.analysis or digest != snapshot.result_sha256:
        raise ValueError("analysis changed; reload the review")
    if (
        snapshot.svd_path is not None
        and hashlib.sha256(snapshot.svd_path.read_bytes()).hexdigest() != snapshot.svd_sha256
    ):
        raise ValueError("SVD changed; reload the review")
    if snapshot.target_context_id is not None and (
        target_svd is None
        or target_svd.context_id != snapshot.target_context_id
        or target_svd.sha256 != snapshot.svd_sha256
    ):
        raise ValueError("target context or SVD changed; reload the review")
    if snapshot.include_indirect:
        _, digest = load_indirect_result(snapshot.image, snapshot.analysis, snapshot.result_sha256)
        if digest != snapshot.indirect_sha256:
            raise ValueError("indirect analysis changed; reload the review")


def _write_annotations(snapshot: ReverseSnapshot, document: JsonObject) -> None:
    path = _annotation_path(snapshot)
    temporary = path.with_name(f".annotations-{uuid4().hex}.tmp")
    try:
        with temporary.open("x", encoding="utf-8") as output:
            json.dump(document, output, indent=2, ensure_ascii=True)
            output.write("\n")
        temporary.replace(path)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise


def approve_proposal(
    snapshot: ReverseSnapshot,
    assessment: FunctionHardwareAssessment,
    proposal_index: int,
    target_svd: TargetSvd | None = None,
) -> JsonObject:
    """Persist one explicitly selected proposal, retaining its original name and evidence."""
    if assessment not in snapshot.assessments or not 0 <= proposal_index < len(
        assessment.proposals
    ):
        raise ValueError("selected proposal is not part of this snapshot")
    verify_reverse_snapshot(snapshot, target_svd)
    document = read_annotations(snapshot)
    annotations = cast(list[JsonObject], document["annotations"])
    if any(item["function_address"] == assessment.function_start for item in annotations):
        raise ValueError("function already has an approved annotation; remove it first")
    proposal = assessment.proposals[proposal_index]
    annotations.append(
        {
            "function_address": assessment.function_start,
            "original_name": assessment.original_name,
            "applied_name": proposal.suggested_name,
            "proposal": {
                "rule_id": proposal.rule_id,
                "decision": proposal.decision,
                "suggested_name": proposal.suggested_name,
                "role": proposal.role,
                "confidence": proposal.confidence,
                "evidence": list[JsonValue](proposal.evidence),
            },
        }
    )
    _write_annotations(snapshot, document)
    return document


def remove_annotation(
    snapshot: ReverseSnapshot, address: int, target_svd: TargetSvd | None = None
) -> JsonObject:
    """Remove an approved annotation without changing the provider's original name."""
    verify_reverse_snapshot(snapshot, target_svd)
    document = read_annotations(snapshot)
    annotations = cast(list[JsonObject], document["annotations"])
    remaining: list[JsonValue] = [
        item for item in annotations if item["function_address"] != address
    ]
    if len(remaining) == len(annotations):
        raise ValueError("selected function has no approved annotation")
    document["annotations"] = remaining
    _write_annotations(snapshot, document)
    return document


def export_annotations(
    snapshot: ReverseSnapshot, destination: Path, target_svd: TargetSvd | None = None
) -> int:
    """Export approved annotations without replacing an existing file."""
    verify_reverse_snapshot(snapshot, target_svd)
    document = read_annotations(snapshot)
    with destination.expanduser().open("x", encoding="utf-8") as output:
        json.dump(document, output, indent=2, ensure_ascii=True)
        output.write("\n")
    return len(cast(list[JsonObject], document["annotations"]))
