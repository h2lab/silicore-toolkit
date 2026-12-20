# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Local product commands; only an explicit target attachment refreshes RPC status."""

import asyncio
from collections.abc import Callable
from dataclasses import asdict
import hashlib
import json
from pathlib import Path

from pyGdbToolkit.shared.rtos import DEFAULT_PROJECT_REGISTRY
from silicore_audit import (
    AnalysisEvidence,
    AnalysisLocation,
    AuditAction,
    AuditArtifact,
    AuditProject,
    Evidence,
    RegisterReference,
    Review,
    SecurityFinding,
    store,
)
from silicore_audit.report import export
from silicore_audit.model import CONTROLS, CONTROLS_VERSION

from .audit import AuditContext, AuditContextManager, ProjectContext
from .firmware import FirmwareWorkspace, firmware_input_digest
from .llm.contracts import JsonObject, JsonValue
from .llm.firmware_evidence import load_firmware_analysis
from .project import RpcRequester
from .reverse import load_reverse_snapshot, verify_reverse_snapshot

HELP = """audit product create DB NAME VERSION | open DB | close
audit product attach project | sources | target LABEL
audit product attach manifest RTOS ROOT
audit product attach firmware IMAGE_ID COMPONENT | analysis IMAGE_ID COMPONENT PROVIDER
audit product attach instruction IMAGE_ID COMPONENT PROVIDER FUNCTION INSTRUCTION [SVD_FILE]
audit product attach document COMPONENT FILE | test COMPONENT FILE
audit product scope | requirements | evidence | assess | coverage | findings
audit product review REQUIREMENT satisfied|not_satisfied|not_applicable ID REVIEWER REASON
audit product note REQUIREMENT ID REVIEWER CLASS SEVERITY CONFIDENCE SUMMARY IMPACT LIMITS ADVICE
audit product observations | observation RECORD_ID | summary
audit product share on|tools|off | report NEW.json|NEW.pdf"""


def _revision(project: AuditProject) -> JsonObject:
    raw = json.dumps(asdict(project), sort_keys=True, separators=(",", ":")).encode()
    return {"revision": len(project.records), "sha256": hashlib.sha256(raw).hexdigest()}


def _tools(project: AuditProject) -> Callable[[str, JsonObject], JsonObject]:
    revision = _revision(project)

    def query(name: str, args: JsonObject) -> JsonObject:
        if name == "audit_requirements":
            controls: list[JsonValue] = [
                {"key": c.key, "description": c.description, "status": project.assess(c).status}
                for c in CONTROLS
            ]
            return {
                **revision,
                "controls_catalogue_version": CONTROLS_VERSION,
                "controls": controls,
            }
        control = next((c for c in CONTROLS if c.key == args["requirement"]), None)
        if control is None:
            raise ValueError("unknown requirement")
        result = project.assess(control)
        if name == "audit_evidence":
            offset = args["offset"]
            if type(offset) is not int:
                raise ValueError("expected a page offset")
            items: list[JsonValue] = []
            for index in result.candidates[offset : offset + 5]:
                record = project.records[index - 1]
                evidence = record.action
                assert isinstance(evidence, Evidence)
                item: JsonObject = {
                    "id": index,
                    "at": record.at,
                    "kind": evidence.kind,
                    "artifacts": len(evidence.artifacts),
                    "limitation": evidence.limitation[:320],
                }
                if isinstance(evidence, AnalysisEvidence):
                    location = evidence.location
                    item["location"] = {
                        "function_address": location.function_address,
                        "function_name": location.function_name,
                        "instruction_address": location.instruction_address,
                        "mnemonic": location.mnemonic,
                        "registers": [
                            {
                                "peripheral": ref.peripheral,
                                "register": ref.register,
                                "address": ref.address,
                                "operation": ref.operation,
                                "confidence": ref.confidence,
                            }
                            for ref in location.registers
                        ],
                        "unmatched": list(location.unmatched),
                    }
                items.append(item)
            return {
                **revision,
                "requirement": control.key,
                "status": result.status,
                "items": items,
                "has_more": offset + len(items) < len(result.candidates),
            }
        if name != "audit_propose":
            raise ValueError("unknown product operation")
        evidence_id = args["evidence_id"]
        if type(evidence_id) is not int or evidence_id not in result.candidates:
            raise ValueError("expected a current evidence ID for this requirement")
        return {**revision, **args, "status": "pending_human_review"}

    return query


def _project(project: ProjectContext | None, kind: str) -> Evidence:
    if project is None:
        raise ValueError("load a project first")
    description = project.description
    name = description.name or project.rtos
    components = description.components
    artifacts: list[AuditArtifact] = []
    if kind == "sources":
        for component in components:
            if component.sources is not None:
                revision = component.revision or "revision unknown"
                declaration = f"{component.sources} ({revision})"
                artifacts.append(
                    AuditArtifact(
                        component.name,
                        declaration,
                        hashlib.sha256(declaration.encode()).hexdigest(),
                    )
                )
        limitation = "Declared local source roots only; hashes cover declarations, not files"
    else:
        for item in project.artifacts:
            owners = [c.name for c in components if item.path in c.executables]
            for owner in owners or [name]:
                artifacts.append(AuditArtifact(owner, item.path, item.sha256))
        limitation = "Transferred build artifacts only; installed version not verified"
    if not artifacts:
        raise ValueError(f"no {kind} references available")
    return Evidence(
        kind, name, tuple(artifacts), f"{description.version or 'unknown version'}: {limitation}"
    )


def _target(snapshot: AuditContext, label: str) -> Evidence:
    artifacts = []
    missing = []
    for key, part in (
        ("cores", snapshot.cores),
        ("svd", snapshot.svd),
        ("execution", snapshot.execution),
        ("rtos", snapshot.rtos),
    ):
        if part.data is None:
            missing.append(key)
            continue
        raw = json.dumps(part.data, sort_keys=True, separators=(",", ":")).encode()
        artifacts.append(AuditArtifact(label, part.source, hashlib.sha256(raw).hexdigest()))
    if not artifacts:
        raise ValueError("no target observations available")
    return Evidence(
        "target",
        label,
        tuple(artifacts),
        f"Status digests at {snapshot.captured_at}; unavailable: "
        f"{', '.join(missing) or 'none'}; label supplied by operator",
    )


def _instruction(
    workspace: FirmwareWorkspace,
    image_id: str,
    component: str,
    provider: str,
    function_address: str,
    instruction_address: str,
    svd: str | None,
) -> AnalysisEvidence:
    image = next((item for item in workspace.list_images() if item.image_id == image_id), None)
    if image is None:
        raise ValueError("unknown firmware image")
    function_start = int(function_address, 0)
    instruction_start = int(instruction_address, 0)
    snapshot = load_reverse_snapshot(image, provider, Path(svd) if svd is not None else None, None)
    functions = [f for f in snapshot.analysis.functions if f.start == function_start]
    if len(functions) != 1:
        raise ValueError("expected exactly one function at the selected address")
    function = functions[0]
    instructions = [i for i in function.instructions if i.address == instruction_start]
    if len(instructions) != 1 or not function.start <= instruction_start < function.end:
        raise ValueError("expected exactly one instruction inside the selected function")
    instruction = instructions[0]
    registers: list[RegisterReference] = []
    unmatched: list[str] = []
    if snapshot.profile is not None:
        for profile in snapshot.profile.functions:
            if profile.function_start == function_start:
                registers.extend(
                    RegisterReference(
                        access.peripheral_name,
                        access.register_name,
                        access.address,
                        access.operation,
                        access.confidence,
                    )
                    for access in profile.accesses
                    if access.instruction_address == instruction_start
                )
        unmatched.extend(
            f"{ref.address:#x}: {ref.reason}"
            for ref in snapshot.profile.unmatched_references
            if ref.function_start == function_start and ref.instruction_address == instruction_start
        )
    if len(registers) + len(unmatched) > 32:
        raise ValueError("too many references for one instruction; inspect the reverse view")
    location = AnalysisLocation(
        function_start,
        function.name,
        instruction_start,
        instruction.mnemonic,
        instruction.operands,
        tuple(registers),
        tuple(unmatched),
    )
    artifacts = [
        AuditArtifact(component, image_id, snapshot.analysis.sha256),
        AuditArtifact(component, f"{provider} result", snapshot.result_sha256),
    ]
    if snapshot.svd_sha256 is not None:
        artifacts.append(AuditArtifact(component, "local SVD", snapshot.svd_sha256))
    verify_reverse_snapshot(snapshot)
    return AnalysisEvidence(
        "analysis",
        f"{component}/{provider}/{image_id}/{function_start:x}/{instruction_start:x}",
        tuple(artifacts),
        "Static provider evidence only; execution and target/SVD correspondence not verified",
        location,
    )


def _local(args: list[str], workspace: FirmwareWorkspace) -> Evidence:
    match args:
        case ["instruction", image_id, component, provider, function, instruction]:
            return _instruction(
                workspace, image_id, component, provider, function, instruction, None
            )
        case ["instruction", image_id, component, provider, function, instruction, svd]:
            return _instruction(
                workspace, image_id, component, provider, function, instruction, svd
            )
        case ["manifest", rtos, directory]:
            if rtos not in DEFAULT_PROJECT_REGISTRY.names:
                raise ValueError("unknown RTOS project type")
            root = Path(directory).expanduser().resolve(strict=True)
            manifest = DEFAULT_PROJECT_REGISTRY.manifest(rtos).project_file
            path = root / manifest
            if path.is_symlink() or not path.is_file():
                raise ValueError("expected a regular local project declaration")
            data = path.read_bytes()
            description = DEFAULT_PROJECT_REGISTRY.describe(rtos, data)
            digest = hashlib.sha256(data).hexdigest()
            return Evidence(
                "sources",
                description.name or rtos,
                tuple(
                    AuditArtifact(c.name, f"{manifest}: {c.revision or 'unknown revision'}", digest)
                    for c in description.components
                ),
                "Offline declaration only; no source contents, build or target verified",
            )
        case ["document" | "test" as kind, component, filename]:
            path = Path(filename).expanduser()
            if not path.is_file() or path.is_symlink():
                raise ValueError("expected a regular local file")
            with path.open("rb") as file:
                digest = hashlib.file_digest(file, "sha256").hexdigest()
            return Evidence(
                kind,
                f"{component}/{path.name}",
                (AuditArtifact(component, path.name, digest),),
                "Operator-selected file; contents not evaluated",
            )
        case ["firmware", image_id, component] | ["analysis", image_id, component, _]:
            image = next((i for i in workspace.list_images() if i.image_id == image_id), None)
            if image is None:
                raise ValueError("unknown firmware image")
            if args[0] == "analysis":
                analysis, digest = load_firmware_analysis(image, args[3])
                return Evidence.analysis(component, analysis, digest)
            return Evidence(
                "firmware",
                component,
                (AuditArtifact(component, image_id, firmware_input_digest(image)),),
                "Local image identity only; no association with live target implied",
            )
        case _:
            raise ValueError(HELP)


class ProductSession:
    """Hold the currently selected product separately from the conversation journal."""

    def __init__(self) -> None:
        """Start without a selected product."""
        self._active: tuple[Path, AuditProject] | None = None
        self._lock = asyncio.Lock()

    @property
    def path(self) -> Path | None:
        """Return the selected journal for export destination protection."""
        return self._active[0] if self._active else None

    def checkpoint(self, *, full: bool = False) -> JsonObject:
        """Capture the selected revision without depending on future file access."""
        if self._active is None:
            return {}
        project = self._active[1]
        data: JsonObject = {
            **_revision(project),
            "product": project.name,
            "version": project.version,
        }
        if full:
            data["report"] = json.loads(json.dumps(project.report()))
        elif project.records:
            data["record"] = json.loads(json.dumps(asdict(project.records[-1])))
        return data

    async def execute(
        self,
        args: list[str],
        audit: AuditContextManager,
        workspace: FirmwareWorkspace,
        client: RpcRequester,
    ) -> str:
        """Serialize operator commands and prevent cross-product writes."""
        async with self._lock:
            return await self._execute(args, audit, workspace, client)

    async def _execute(
        self,
        args: list[str],
        audit: AuditContextManager,
        workspace: FirmwareWorkspace,
        client: RpcRequester,
    ) -> str:
        match args:
            case [] | ["help"]:
                return HELP
            case ["close"]:
                self._active = None
                audit.product_coverage = None
                audit.product_tools = None
                return "Product closed"
            case ["create", filename, _, _] | ["open", filename]:
                path = Path(filename).expanduser().resolve()
                if args[0] == "create":
                    project = AuditProject(args[2], args[3])
                    await asyncio.to_thread(store.create, path, project)
                else:
                    project = await asyncio.to_thread(store.load, path)
                self._active = path, project
                audit.product_coverage = None
                audit.product_tools = None
                return f"{project.name} {project.version}: revision {len(project.records)}"
        if self._active is None:
            raise ValueError("use audit product create or open first")
        path, project = self._active
        action: AuditAction
        match args:
            case ["attach", "target", label]:
                action = _target(await audit.refresh(client), label)
            case ["attach", "project" | "sources" as kind]:
                action = _project(audit.project, kind)
            case ["attach", *params]:
                action = await asyncio.to_thread(_local, params, workspace)
            case ["review", key, status, index, reviewer, reason]:
                action = Review(key, status, int(index), reviewer, reason)
            case [
                "note",
                key,
                index,
                reviewer,
                level,
                severity,
                confidence,
                summary,
                impact,
                limits,
                advice,
            ]:
                action = SecurityFinding(
                    key,
                    int(index),
                    reviewer,
                    level,
                    severity,
                    confidence,
                    summary,
                    impact,
                    limits,
                    advice,
                )
            case ["observations"]:
                return json.dumps(project.findings(), indent=2)
            case ["observation", record_id]:
                number = int(record_id)
                finding = next((f for f in project.findings() if f["id"] == number), None)
                if finding is None:
                    raise ValueError("unknown observation record")
                evidence_id = finding["evidence_id"]
                assert isinstance(evidence_id, int)
                return json.dumps(
                    {"observation": finding, "evidence": asdict(project.records[evidence_id - 1])},
                    indent=2,
                )
            case ["summary"]:
                return json.dumps(project.report()["executive_summary"], indent=2)
            case ["share", "on" | "tools" | "off" as state]:
                audit.product_coverage = project.coverage() if state != "off" else None
                audit.product_tools = _tools(project) if state == "tools" else None
                return f"Product sharing for new agent sessions: {state}"
            case ["report", filename]:
                await asyncio.to_thread(export, Path(filename).expanduser(), project)
                return f"Unmasked product report: {filename} (revision {len(project.records)})"
            case ["scope"]:
                return f"{project.name} {project.version}: revision {len(project.records)}"
            case ["evidence"]:
                return json.dumps(
                    {
                        i: asdict(r)
                        for i, r in enumerate(project.records, 1)
                        if isinstance(r.action, Evidence)
                    },
                    indent=2,
                )
            case ["requirements" | "coverage" | "assess" | "findings" as section]:
                key = "assessments" if section == "assess" else section
                return json.dumps(project.report()[key], indent=2)
            case _:
                raise ValueError(HELP)
        updated = await asyncio.to_thread(store.record, path, project, action)
        self._active = path, updated
        audit.product_coverage = None
        audit.product_tools = None
        return f"Recorded #{len(updated.records)}; coverage sharing off"
