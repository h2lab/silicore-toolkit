# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Immutable product evidence and human decisions bound to a scope revision."""

from collections import Counter
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
import re
from typing import Self

from silicore_analysis import FirmwareAnalysis
from silicore_analysis.elf import ElfAddressEvidence


def _text(*values: str) -> None:
    if any(not isinstance(v, str) or not v.strip() or not v.isprintable() for v in values):
        raise ValueError("expected non-empty printable text")


@dataclass(frozen=True)
class AuditArtifact:
    """A component-scoped reference, not a copy of the underlying file."""

    component: str
    reference: str
    sha256: str

    def __post_init__(self) -> None:
        """Validate the reference and its content identity."""
        _text(self.component, self.reference, self.sha256)
        if not re.fullmatch("[0-9a-f]{64}", self.sha256):
            raise ValueError("invalid artifact SHA-256")


@dataclass(frozen=True)
class AuditRequirement:
    """A documentary control and the evidence categories accepted for review."""

    key: str
    description: str
    accepts: tuple[str, ...]
    frameworks: tuple[str, ...] = ()


CONTROLS_VERSION = 2
CONTROLS = (
    AuditRequirement(
        "build", "Identify the released build", ("project", "firmware"), ("NIST SSDF PS.3",)
    ),
    AuditRequirement("sources", "Document source revisions", ("sources", "document")),
    AuditRequirement("analysis", "Review static analysis coverage", ("analysis",)),
    AuditRequirement("target", "Confirm the hardware inventory", ("target", "document")),
    AuditRequirement("production", "Document production configuration", ("document",)),
    AuditRequirement(
        "boot",
        "Review boot policy and implementation",
        ("document", "sources", "analysis"),
        ("PSA Certified", "SESIP"),
    ),
    AuditRequirement(
        "update",
        "Review update procedure and implementation",
        ("document", "sources", "analysis"),
        ("IEC 62443-4-1 SUM", "SESIP"),
    ),
    AuditRequirement(
        "access",
        "Review authentication and access policy",
        ("document", "sources", "analysis", "target"),
        ("IEC 62443-4-2 FR 1",),
    ),
    AuditRequirement("qualification", "Review qualification results", ("test",)),
    AuditRequirement("dependencies", "Review component inventory", ("project", "document")),
    AuditRequirement(
        "memory",
        "Review input handling and memory safety",
        ("document", "sources", "analysis", "test"),
        ("NIST SP 800-218",),
    ),
    AuditRequirement(
        "debug",
        "Review debug interfaces and production access",
        ("document", "sources", "analysis", "target"),
        ("NISTIR 8259A",),
    ),
)
_KINDS = {kind for control in CONTROLS for kind in control.accepts}


@dataclass(frozen=True)
class Evidence:
    """One immutable snapshot of related references from the same source."""

    kind: str
    source: str
    artifacts: tuple[AuditArtifact, ...]
    limitation: str

    def __post_init__(self) -> None:
        """Reject empty or unknown evidence categories."""
        _text(self.kind, self.source, self.limitation)
        if self.kind not in _KINDS or not self.artifacts:
            raise ValueError("unknown evidence category or empty artifact list")

    @classmethod
    def analysis(cls, component: str, analysis: FirmwareAnalysis, digest: str) -> Self:
        """Build a reference to a verified provider snapshot without interpreting it."""
        functions = analysis.functions
        entries = {function.start for function in functions}
        calls = sum(len(function.calls) for function in functions)
        external = sum(call.target not in entries for f in functions for call in f.calls)
        empty = sum(not f.instructions for f in functions)
        return cls(
            "analysis",
            f"{component}/{analysis.provider}",
            (
                AuditArtifact(component, analysis.image_id, analysis.sha256),
                AuditArtifact(component, f"{analysis.provider} result", digest),
            ),
            f"{len(functions)} functions ({empty} without instructions); "
            f"{external}/{calls} reported calls outside the function index; "
            "static only, total image coverage unknown"
            + ("; " + "; ".join(analysis.limitations) if analysis.limitations else ""),
        )


@dataclass(frozen=True)
class ProjectFirmwareEvidence(Evidence):
    """A historical association with an explicit named-project link."""

    project_name: str
    project_link_id: int

    def __post_init__(self) -> None:
        """Validate both the evidence and its project link identity."""
        super().__post_init__()
        _text(self.project_name)
        if type(self.project_link_id) is not int or self.project_link_id < 1:
            raise ValueError("invalid project firmware link ID")


@dataclass(frozen=True)
class RegisterReference:
    """A static SVD match for one instruction, including mapping uncertainty."""

    peripheral: str
    register: str
    address: int
    operation: str
    confidence: str

    def __post_init__(self) -> None:
        """Validate the retained register reference."""
        _text(self.peripheral, self.register)
        if type(self.address) is not int or self.address < 0:
            raise ValueError("register address must be non-negative")
        if self.operation not in ("read", "write", "read_write", "unknown"):
            raise ValueError("invalid register operation")
        if self.confidence not in ("low", "medium", "high"):
            raise ValueError("invalid register confidence")


@dataclass(frozen=True)
class AnalysisLocation:
    """A provider-reported instruction and optional SVD correlation."""

    function_address: int
    function_name: str
    instruction_address: int
    mnemonic: str
    operands: tuple[str, ...]
    registers: tuple[RegisterReference, ...]
    unmatched: tuple[str, ...]

    def __post_init__(self) -> None:
        """Validate a serialized analysis location."""
        _text(self.function_name, self.mnemonic)
        for address in (self.function_address, self.instruction_address):
            if type(address) is not int or address < 0:
                raise ValueError("analysis addresses must be non-negative")
        if not isinstance(self.operands, tuple) or not all(
            isinstance(value, str) for value in self.operands
        ):
            raise ValueError("instruction operands must be strings")
        if not isinstance(self.registers, tuple) or not all(
            isinstance(value, RegisterReference) for value in self.registers
        ):
            raise ValueError("invalid register references")
        if not isinstance(self.unmatched, tuple) or not all(
            isinstance(value, str) and value.strip() for value in self.unmatched
        ):
            raise ValueError("invalid unresolved references")


@dataclass(frozen=True)
class AnalysisEvidence(Evidence):
    """A precise static instruction and its original artifact identities."""

    location: AnalysisLocation

    def __post_init__(self) -> None:
        """Require a validated analysis location."""
        super().__post_init__()
        if self.kind != "analysis" or not isinstance(self.location, AnalysisLocation):
            raise ValueError("analysis evidence requires an analysis location")


@dataclass(frozen=True)
class ElfAnalysisEvidence(AnalysisEvidence):
    """Instruction evidence enriched with bounded ELF and DWARF metadata."""

    elf: ElfAddressEvidence

    def __post_init__(self) -> None:
        """Require a validated correlation."""
        super().__post_init__()
        if not isinstance(self.elf, ElfAddressEvidence):
            raise ValueError("ELF evidence requires an address correlation")


@dataclass(frozen=True)
class ProjectElfAnalysisEvidence(ElfAnalysisEvidence):
    """Instruction correlation bound to an explicit project association."""

    project_name: str
    project_link_id: int

    def __post_init__(self) -> None:
        """Validate the instruction correlation and project link identity."""
        super().__post_init__()
        _text(self.project_name)
        if type(self.project_link_id) is not int or self.project_link_id < 1:
            raise ValueError("invalid project firmware link ID")


@dataclass(frozen=True)
class Review:
    """A local auditor's decision, not an agent-generated conclusion."""

    requirement: str
    decision: str
    evidence_id: int
    reviewer: str
    rationale: str


@dataclass(frozen=True)
class SecurityFinding:
    """An operator assessment, independent of the compliance decision."""

    requirement: str
    evidence_id: int
    reviewer: str
    classification: str
    severity: str
    confidence: str
    summary: str
    impact: str
    limitations: str
    recommendation: str

    def __post_init__(self) -> None:
        """Reject incomplete assessments and unsupported levels."""
        _text(
            self.requirement,
            self.reviewer,
            self.summary,
            self.impact,
            self.limitations,
            self.recommendation,
        )
        if self.classification not in ("hypothesis", "probable", "confirmed"):
            raise ValueError("expected hypothesis, probable or confirmed")
        if self.severity not in ("low", "medium", "high", "critical"):
            raise ValueError("expected low, medium, high or critical severity")
        if self.confidence not in ("low", "medium", "high"):
            raise ValueError("expected low, medium or high confidence")


def _validate_supporting_ids(primary: int, supporting: tuple[int, ...]) -> None:
    if (
        not isinstance(supporting, tuple)
        or not 1 <= len(supporting) <= 31
        or any(type(index) is not int or index < 1 for index in supporting)
        or len(set(supporting)) != len(supporting)
        or primary in supporting
    ):
        raise ValueError("expected distinct supporting evidence IDs")


@dataclass(frozen=True)
class CorroboratedFinding(SecurityFinding):
    """A finding supported by additional evidence, possibly of other categories."""

    supporting_evidence_ids: tuple[int, ...]

    def __post_init__(self) -> None:
        """Require distinct bounded references, excluding the primary evidence."""
        super().__post_init__()
        _validate_supporting_ids(self.evidence_id, self.supporting_evidence_ids)


AuditAction = Evidence | Review | SecurityFinding


@dataclass(frozen=True)
class AssessmentResult:
    """Current control status and candidate evidence IDs."""

    requirement: str
    status: str
    candidates: tuple[int, ...]
    review: Review | None


@dataclass(frozen=True)
class Record:
    """One append-only action, identified by its one-based position."""

    at: str
    action: AuditAction


@dataclass(frozen=True)
class AuditProject:
    """A release and the complete sequence of evidence and review actions."""

    name: str
    version: str
    records: tuple[Record, ...] = ()

    def __post_init__(self) -> None:
        """Require a named release."""
        _text(self.name, self.version)

    def append(self, action: AuditAction, at: str | None = None) -> Self:
        """Validate a review against current evidence before recording it."""
        if isinstance(action, Review):
            _text(action.requirement, action.decision, action.reviewer, action.rationale)
            if action.decision not in (
                "satisfied",
                "not_satisfied",
                "not_applicable",
            ):
                raise ValueError("unknown decision")
        if isinstance(action, (Review, SecurityFinding)):
            control = next((c for c in CONTROLS if c.key == action.requirement), None)
            if control is None:
                raise ValueError("unknown requirement")
            if (
                type(action.evidence_id) is not int
                or action.evidence_id not in self.assess(control).candidates
            ):
                raise ValueError("review requires current evidence of an accepted category")
            if isinstance(action, CorroboratedFinding):
                self.validate_supporting_evidence(
                    action.evidence_id, action.supporting_evidence_ids
                )
        timestamp = datetime.now(UTC).isoformat() if at is None else at
        _text(timestamp)
        if datetime.fromisoformat(timestamp).tzinfo is None:
            raise ValueError("audit timestamps require a timezone")
        return replace(self, records=(*self.records, Record(timestamp, action)))

    def validate_supporting_evidence(self, primary: int, supporting: tuple[int, ...]) -> None:
        """Reject ambiguous, missing, non-evidence or superseded corroboration."""
        _validate_supporting_ids(primary, supporting)
        current = {
            index for requirement in CONTROLS for index in self.assess(requirement).candidates
        }
        if any(index not in current for index in supporting):
            raise ValueError("finding requires current supporting evidence")

    def assess(self, control: AuditRequirement) -> AssessmentResult:
        """Never infer compliance from presence; invalidate on any scope change."""
        latest: dict[tuple[str, str], int] = {}
        review = None
        stale = False
        for index, record in enumerate(self.records, 1):
            action = record.action
            if isinstance(action, Evidence):
                if action.kind in control.accepts:
                    latest[action.kind, action.source] = index
                stale = review is not None
            elif isinstance(action, Review) and action.requirement == control.key:
                review = action
                stale = False
        status = "review_required" if latest else "insufficient_evidence"
        if review is not None:
            status = "stale" if stale else review.decision
        return AssessmentResult(control.key, status, tuple(sorted(latest.values())), review)

    def coverage(self) -> dict[str, int]:
        """Count statuses only; suitable for a non-identifying agent summary."""
        return dict(Counter(self.assess(c).status for c in CONTROLS))

    def findings(self) -> list[dict[str, object]]:
        """Return independent observations with stable journal IDs and freshness."""
        latest = max(
            (i for i, r in enumerate(self.records, 1) if isinstance(r.action, Evidence)),
            default=0,
        )
        return [
            {"id": i, "at": r.at, "stale": i < latest, **asdict(r.action)}
            for i, r in enumerate(self.records, 1)
            if isinstance(r.action, SecurityFinding)
        ]

    def report(self) -> dict[str, object]:
        """Build the shared JSON and PDF projection, including historical decisions."""
        results = [self.assess(c) for c in CONTROLS]
        observations = self.findings()
        current = [f for f in observations if not f["stale"]]
        gaps = [asdict(r) for r in results if r.status == "not_satisfied"]
        pending = sum(
            r.status in ("review_required", "insufficient_evidence", "stale") for r in results
        )
        return {
            "schema_version": 1,
            "product": self.name,
            "version": self.version,
            "revision": len(self.records),
            "controls_catalogue_version": CONTROLS_VERSION,
            "method": "Documentary review of snapshots only; framework references are indicative, "
            "not live verification or certification.",
            "executive_summary": {
                "controls": len(results),
                "pending_controls": pending,
                "compliance_gaps": len(gaps),
                "current_observations": len(current),
                "confirmed_by_reviewer": sum(f["classification"] == "confirmed" for f in current),
                "stale_observations": len(observations) - len(current),
            },
            "coverage": self.coverage(),
            "requirements": [asdict(c) for c in CONTROLS],
            "assessments": [asdict(r) for r in results],
            "findings": gaps,
            "security_findings": observations,
            "history": [asdict(r) for r in self.records],
        }
