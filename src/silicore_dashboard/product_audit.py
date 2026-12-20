# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Local product commands; only an explicit target attachment refreshes RPC status."""

import asyncio
from dataclasses import asdict
import hashlib
import json
from pathlib import Path

from pyGdbToolkit.shared.rtos import DEFAULT_PROJECT_REGISTRY
from silicore_audit import (
    AuditAction,
    AuditArtifact,
    AuditProject,
    Evidence,
    Review,
    SecurityFinding,
    store,
)
from silicore_audit.report import export

from .audit import AuditContext, AuditContextManager, ProjectContext
from .firmware import FirmwareWorkspace, firmware_input_digest
from .llm.firmware_evidence import load_firmware_analysis
from .project import RpcRequester

HELP = """audit product create DB NAME VERSION | open DB | close
audit product attach project | sources | target LABEL
audit product attach manifest RTOS ROOT
audit product attach firmware IMAGE_ID COMPONENT | analysis IMAGE_ID COMPONENT PROVIDER
audit product attach document COMPONENT FILE | test COMPONENT FILE
audit product scope | requirements | evidence | assess | coverage | findings
audit product review REQUIREMENT satisfied|not_satisfied|not_applicable ID REVIEWER REASON
audit product note REQUIREMENT ID REVIEWER CLASS SEVERITY CONFIDENCE SUMMARY IMPACT LIMITS ADVICE
audit product observations | observation RECORD_ID | summary
audit product share on|off | report NEW.json|NEW.pdf"""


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


def _local(args: list[str], workspace: FirmwareWorkspace) -> Evidence:
    match args:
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
            case ["share", "on" | "off" as state]:
                audit.product_coverage = project.coverage() if state == "on" else None
                return f"Coverage counts for new agent sessions: {state}"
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
        return f"Recorded #{len(updated.records)}; coverage sharing off"
