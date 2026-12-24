# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Local product commands; only an explicit target attachment refreshes RPC status."""

import asyncio
from collections.abc import Callable
from dataclasses import asdict, replace
import hashlib
import io
import json
import os
from pathlib import Path
import stat

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from pyGdbToolkit.shared.rtos import DEFAULT_PROJECT_REGISTRY, ProjectDescription
from silicore_analysis.elf import correlate_elf_address
from silicore_audit import (
    AnalysisEvidence,
    AnalysisLocation,
    AuditAction,
    AuditArtifact,
    AuditProject,
    ComponentAssumption,
    Controllability,
    CorroboratedFinding,
    Evidence,
    RegisterReference,
    Review,
    SecurityFinding,
    TaskAssignment,
    ThreatElementKind,
    ThreatModel,
    Trust,
    project_threat_model,
    store,
)
from silicore_audit.report import export
from silicore_audit.model import (
    CONTROLS,
    CONTROLS_VERSION,
    ElfAnalysisEvidence,
    ProjectElfAnalysisEvidence,
    ProjectFirmwareEvidence,
)

from .audit import AuditContext, AuditContextManager, ProjectContext
from .firmware import FirmwareWorkspace, firmware_input_digest
from .llm.contracts import JsonObject, JsonValue
from .llm.firmware_evidence import load_firmware_analysis
from .llm.sources import SourceBrowser
from .project import RpcRequester
from .project_firmware import current_project_firmware_link
from .projects import SavedProject
from .reverse import load_reverse_snapshot, verify_reverse_snapshot

HELP = """audit product attach project | sources | target LABEL
audit product attach manifest RTOS ROOT
audit product attach firmware IMAGE_ID COMPONENT | analysis IMAGE_ID COMPONENT PROVIDER
audit product attach project-firmware LINK_ID
audit product attach project-correlate LINK_ID FUNCTION INSTRUCTION [--svd FILE] [--source PROJECT_PATH]
audit product attach instruction IMAGE_ID COMPONENT PROVIDER FUNCTION INSTRUCTION [SVD_FILE]
audit product attach correlate IMAGE_ID COMPONENT PROVIDER FUNCTION INSTRUCTION [--svd FILE] [--source PROJECT_PATH]
audit product attach identity IMAGE_ID COMPONENT RESULT_EVENT
audit product attach document COMPONENT FILE | test COMPONENT FILE
audit product scope | requirements | evidence | assess | coverage | findings
audit product review REQUIREMENT satisfied|not_satisfied|not_applicable ID REVIEWER REASON
audit product note REQUIREMENT ID[,SUPPORTING_ID...] REVIEWER CLASS SEVERITY CONFIDENCE SUMMARY IMPACT LIMITS ADVICE
audit product observations | observation RECORD_ID | summary
audit product threat create ID NAME RTOS ROOT [--compromised-applications]
audit product threat list | show ID VERSION
audit product threat set ID VERSION KIND COMPONENT TRUST CONTROLLABILITY
audit product threat bind-task ID VERSION TASK APPLICATION
audit product threat unbind-task ID VERSION TASK
audit product threat duplicate ID VERSION NEW_ID NAME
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
        if name == "audit_observation":
            number = args["record_id"]
            finding = next((item for item in project.findings() if item["id"] == number), None)
            if type(number) is not int or finding is None:
                raise ValueError("unknown observation record")
            primary = finding["evidence_id"]
            assert isinstance(primary, int)
            supporting = finding.get("supporting_evidence_ids", ())
            assert isinstance(supporting, tuple)
            references: list[JsonValue] = []
            for index in (primary, *supporting):
                evidence = project.records[index - 1].action
                assert isinstance(evidence, Evidence)
                references.append(
                    {
                        "id": index,
                        "kind": evidence.kind,
                        "limitation": evidence.limitation[:320],
                        "instruction_address": (
                            evidence.location.instruction_address
                            if isinstance(evidence, AnalysisEvidence)
                            else None
                        ),
                    }
                )
            return {
                **revision,
                "observation": json.loads(
                    json.dumps(
                        {
                            key: value[:1024] if isinstance(value, str) else value
                            for key, value in finding.items()
                            if key != "reviewer"
                        }
                    )
                ),
                "evidence": references,
                "truncated": any(
                    isinstance(value, str) and len(value) > 1024
                    for key, value in finding.items()
                    if key != "reviewer"
                )
                or any(
                    len(project.records[index - 1].action.limitation) > 320
                    for index in (primary, *supporting)
                    if isinstance(project.records[index - 1].action, Evidence)
                ),
                "note": "Bounded historical metadata; stale observations require re-evaluation.",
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
                if isinstance(evidence, (ProjectFirmwareEvidence, ProjectElfAnalysisEvidence)):
                    item["project_firmware"] = {
                        "project": evidence.project_name,
                        "link_id": evidence.project_link_id,
                        "status": "historical; revalidate before use",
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
                    if isinstance(evidence, ElfAnalysisEvidence):
                        item["elf"] = json.loads(json.dumps(asdict(evidence.elf)))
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
        supporting = args.get("supporting_evidence_ids", [])
        if not isinstance(supporting, list) or not all(
            isinstance(index, str) and index.isascii() and index.isdecimal() for index in supporting
        ):
            raise ValueError("expected decimal supporting evidence IDs")
        if supporting:
            project.validate_supporting_evidence(
                evidence_id, tuple(int(index) for index in supporting)
            )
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
    image = workspace.get_image(image_id)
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
        "Static provider evidence only; execution and target/SVD correspondence not verified"
        + (
            "; " + "; ".join(snapshot.analysis.limitations) if snapshot.analysis.limitations else ""
        ),
        location,
    )


def _correlate(
    args: list[str], workspace: FirmwareWorkspace, project: ProjectContext | None
) -> ElfAnalysisEvidence:
    if len(args) < 5:
        raise ValueError(HELP)
    image_id, component, provider, function, instruction, *options = args
    flags: dict[str, str] = {}
    while options:
        if len(options) < 2 or options[0] not in ("--svd", "--source") or options[0] in flags:
            raise ValueError(HELP)
        flags[options[0]] = options[1]
        options = options[2:]
    original = _instruction(
        workspace, image_id, component, provider, function, instruction, flags.get("--svd")
    )
    image = workspace.get_image(image_id)
    if image is None:
        raise ValueError("unknown firmware image")
    artifacts = image.manifest["artifacts"]
    if len(artifacts) != 1 or artifacts[0]["format"] != "elf":
        raise ValueError("ELF correlation requires an imported ELF image")
    artifact = artifacts[0]
    if artifact["size"] > 64 * 1024 * 1024:
        raise ValueError("ELF exceeds the 64 MiB correlation limit")
    fd = os.open(image.directory / artifact["path"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("ELF artifact must be a regular file")
        data = stream.read(64 * 1024 * 1024 + 1)
    if (
        len(data) != artifact["size"]
        or hashlib.sha256(data).hexdigest() != original.artifacts[0].sha256
    ):
        raise ValueError("ELF changed while correlating; retry")
    try:
        correlation = correlate_elf_address(
            ELFFile(io.BytesIO(data)), original.location.instruction_address
        )
    except (ELFError, KeyError, TypeError, IndexError) as error:
        raise ValueError(f"cannot correlate ELF debug information: {error}") from error
    references = list(original.artifacts)
    if "--source" in flags:
        if project is None:
            raise ValueError("load a project before selecting a source")
        source = flags["--source"]
        if not any(
            Path(location.file).name == Path(source).name for location in correlation.locations
        ):
            raise ValueError("selected source name does not match an instruction DWARF location")
        browser = (
            SourceBrowser.for_workspace(project.source_workspace)
            if project.source_workspace is not None
            else SourceBrowser(Path(project.local_root))
        )
        contents = browser.read_bytes(source)
        references.append(AuditArtifact(component, source, hashlib.sha256(contents).hexdigest()))
    if firmware_input_digest(image) != original.artifacts[0].sha256:
        raise ValueError("ELF changed while correlating; retry")
    return ElfAnalysisEvidence(
        original.kind,
        original.source,
        tuple(references),
        original.limitation
        + "; DWARF paths and operator-selected source names do not prove build identity",
        original.location,
        correlation,
    )


def _project_declaration(rtos: str, directory: str) -> tuple[ProjectDescription, str, str]:
    if rtos not in DEFAULT_PROJECT_REGISTRY.names:
        raise ValueError("unknown RTOS project type")
    root = Path(directory).expanduser().resolve(strict=True)
    manifest = DEFAULT_PROJECT_REGISTRY.manifest(rtos).project_file
    path = root / manifest
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected a regular local project declaration")
    data = path.read_bytes()
    return DEFAULT_PROJECT_REGISTRY.describe(rtos, data), manifest, hashlib.sha256(data).hexdigest()


def _local(
    args: list[str], workspace: FirmwareWorkspace, project: ProjectContext | None
) -> Evidence:
    match args:
        case ["correlate", *params]:
            return _correlate(params, workspace, project)
        case ["instruction", image_id, component, provider, function, instruction]:
            return _instruction(
                workspace, image_id, component, provider, function, instruction, None
            )
        case ["instruction", image_id, component, provider, function, instruction, svd]:
            return _instruction(
                workspace, image_id, component, provider, function, instruction, svd
            )
        case ["manifest", rtos, directory]:
            description, manifest, digest = _project_declaration(rtos, directory)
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


def _project_firmware_evidence(saved: SavedProject, link_id: int) -> Evidence:
    link = current_project_firmware_link(saved, link_id)
    provider = link.get("provider")
    kind, component, artifact, digest, image = (
        link.get("kind"),
        link.get("component"),
        link.get("artifact_path"),
        link.get("artifact_sha256"),
        link.get("image_id"),
    )
    if not all(isinstance(value, str) for value in (kind, component, artifact, digest, image)):
        raise ValueError("invalid project firmware link identity")
    assert isinstance(kind, str)
    assert isinstance(component, str)
    assert isinstance(artifact, str)
    assert isinstance(digest, str)
    assert isinstance(image, str)
    artifacts: tuple[AuditArtifact, ...] = (
        AuditArtifact(component, f"project ELF: {artifact}", digest),
        AuditArtifact(component, f"firmware image: {image}", digest),
    )
    limitations = ""
    if provider is not None:
        analysis_digest = link.get("analysis_sha256")
        if not isinstance(provider, str) or not isinstance(analysis_digest, str):
            raise ValueError("invalid project firmware analysis identity")
        artifacts += (AuditArtifact(component, f"{provider} result", analysis_digest),)
        selected = FirmwareWorkspace(saved.firmware).get_image(image)
        if selected is None:
            raise ValueError("project firmware image is unavailable")
        analysis, current_digest = load_firmware_analysis(selected, provider)
        if current_digest != analysis_digest:
            raise ValueError("project firmware analysis changed during evidence collection")
        if analysis.limitations:
            limitations = " " + "; ".join(analysis.limitations)
    return ProjectFirmwareEvidence(
        "analysis" if provider is not None else "firmware",
        f"project {saved.name}, link {link_id}, {kind}/{component}",
        artifacts,
        "Explicit association of matching local ELF snapshots; not proof of target identity, "
        "source build provenance, analysis completeness or source authorization." + limitations,
        saved.name,
        link_id,
    )


def _project_correlate(
    saved: SavedProject,
    args: list[str],
    workspace: FirmwareWorkspace,
    project: ProjectContext | None,
) -> ProjectElfAnalysisEvidence:
    if len(args) < 3:
        raise ValueError(HELP)
    link_id = int(args[0])
    link = current_project_firmware_link(saved, link_id, require_analysis=True)
    image, component, provider, path, digest, analysis_digest = (
        link.get("image_id"),
        link.get("component"),
        link.get("provider"),
        link.get("artifact_path"),
        link.get("artifact_sha256"),
        link.get("analysis_sha256"),
    )
    if not all(
        isinstance(value, str)
        for value in (image, component, provider, path, digest, analysis_digest)
    ):
        raise ValueError("invalid project firmware link identity")
    assert isinstance(image, str) and isinstance(component, str) and isinstance(provider, str)
    assert isinstance(path, str) and isinstance(digest, str) and isinstance(analysis_digest, str)
    if workspace.root.resolve() != saved.firmware.resolve():
        raise ValueError("firmware workspace changed; reload the named project")
    if "--source" in args[3:] and (project is None or project.to_json() != saved.snapshot):
        raise ValueError("source access requires the matching active transferred project")
    original = _correlate([image, component, provider, *args[1:]], workspace, project)
    if original.artifacts[0].sha256 != digest or original.artifacts[1].sha256 != analysis_digest:
        raise ValueError("project firmware analysis changed during correlation")
    if current_project_firmware_link(saved, link_id, require_analysis=True) != link:
        raise ValueError("project firmware association changed during correlation")
    return ProjectElfAnalysisEvidence(
        original.kind,
        f"project {saved.name}, link {link_id}: {original.source}",
        (*original.artifacts, AuditArtifact(component, f"project ELF: {path}", digest)),
        original.limitation + "; project association does not verify target or source provenance",
        original.location,
        original.elf,
        saved.name,
        link_id,
    )


def _threat_model(models: tuple[ThreatModel, ...], model_id: str, version: str) -> ThreatModel:
    number = int(version)
    selected = next(
        (model for model in models if model.model_id == model_id and model.version == number),
        None,
    )
    if selected is None:
        raise ValueError("unknown threat model revision")
    return selected


def _recorded_threat_model(model: ThreatModel) -> str:
    return json.dumps({"status": "recorded", "model": asdict(model)}, indent=2)


def _threat_command(path: Path, project: AuditProject, args: list[str]) -> str:
    match args:
        case ["create", model_id, name, rtos, directory] | [
            "create",
            model_id,
            name,
            rtos,
            directory,
            "--compromised-applications",
        ]:
            description, declaration, digest = _project_declaration(rtos, directory)
            model = project_threat_model(
                model_id,
                name,
                rtos,
                description,
                compromised_applications=len(args) == 6,
            )
            model = replace(model, declaration_name=declaration, declaration_sha256=digest)
            store.save_threat_model(path, model, 0, expected_project=project)
            return _recorded_threat_model(model)
        case ["list"]:
            models = store.load_threat_models(path)
            return json.dumps(
                [
                    {"id": item.model_id, "version": item.version, "name": item.name}
                    for item in models
                ],
                indent=2,
            )
        case ["show", model_id, version]:
            model = _threat_model(store.load_threat_models(path), model_id, version)
            applications = {
                item.name: item for item in model.components if item.kind == "application"
            }
            return json.dumps(
                {
                    "model": asdict(model),
                    "task_assumptions": [
                        {
                            "task": task.task,
                            "application": task.application,
                            "trust": applications[task.application].trust,
                            "controllability": applications[task.application].controllability,
                            "basis": "auditor-declared assignment; not verified",
                        }
                        for task in model.tasks
                    ],
                    "limitation": "Assumptions only; no task identity or compromise verified.",
                },
                indent=2,
            )
        case ["set", model_id, version, kind, component, trust, controllability]:
            model = _threat_model(store.load_threat_models(path), model_id, version)
            selected = ComponentAssumption(
                component, kind, Trust(trust), Controllability(controllability)
            )
            if not any((item.kind, item.name) == (kind, component) for item in model.components):
                raise ValueError("unknown threat model component")
            components = tuple(
                selected if (item.kind, item.name) == (kind, component) else item
                for item in model.components
            )
            updated = replace(model, version=model.version + 1, components=components)
        case ["bind-task", model_id, version, task, application]:
            model = _threat_model(store.load_threat_models(path), model_id, version)
            assignment = TaskAssignment(task, application)
            tasks = tuple(item for item in model.tasks if item.task != task) + (assignment,)
            element = next(
                (
                    item
                    for item in model.elements
                    if item.kind == ThreatElementKind.TASK and item.name == task
                ),
                None,
            )
            parent = next(
                (
                    item
                    for item in model.elements
                    if item.kind == ThreatElementKind.COMPONENT
                    and item.subtype == "application"
                    and item.name == application
                ),
                None,
            )
            if element is not None and parent is None:
                raise ValueError("component has no threat element; use project threat upgrade")
            elements = tuple(
                (
                    replace(item, parent=parent.identifier)
                    if element is not None
                    and parent is not None
                    and item.identifier == element.identifier
                    else item
                )
                for item in model.elements
            )
            updated = replace(model, version=model.version + 1, tasks=tasks, elements=elements)
        case ["unbind-task", model_id, version, task]:
            model = _threat_model(store.load_threat_models(path), model_id, version)
            if not any(item.task == task for item in model.tasks):
                raise ValueError("unknown task assignment")
            updated = replace(
                model,
                version=model.version + 1,
                tasks=tuple(item for item in model.tasks if item.task != task),
                elements=tuple(
                    (
                        replace(item, parent=None)
                        if item.kind == ThreatElementKind.TASK and item.name == task
                        else item
                    )
                    for item in model.elements
                ),
            )
        case ["duplicate", model_id, version, new_id, name]:
            model = _threat_model(store.load_threat_models(path), model_id, version)
            updated = replace(model, model_id=new_id, name=name, version=1)
            store.save_threat_model(path, updated, 0, expected_project=project)
            return _recorded_threat_model(updated)
        case _:
            raise ValueError(HELP)
    store.save_threat_model(path, updated, model.version, expected_project=project)
    return _recorded_threat_model(updated)


def _identity(
    image_id: str,
    component: str,
    sequence: int,
    workspace: FirmwareWorkspace,
    dossier: tuple[JsonObject, list[JsonObject]] | None,
) -> Evidence:
    if dossier is None:
        raise ValueError("start an audit dossier before attaching an identity result")
    metadata, events = dossier
    image = workspace.get_image(image_id)
    if image is None:
        raise ValueError("unknown firmware image")
    if len(image.manifest["artifacts"]) != 1 or image.manifest["artifacts"][0]["format"] != "elf":
        raise ValueError("identity correlation requires an imported ELF")
    digest = firmware_input_digest(image)
    matches = [event for event in events if event.get("sequence") == sequence]
    if len(matches) != 1 or matches[0].get("kind") != "llm_tool_result":
        raise ValueError("expected an identity tool result event in the active dossier")
    event = matches[0]
    payload = event.get("payload")
    if not isinstance(payload, dict):
        raise ValueError("invalid result event")
    result = payload.get("data")
    if not isinstance(result, dict):
        raise ValueError("invalid result event")
    call_id = result.get("call_id")
    session = payload.get("session_id")
    context = payload.get("context_id")
    if not all(isinstance(value, str) and value for value in (call_id, session, context)):
        raise ValueError("identity result lacks session provenance")
    calls: list[tuple[int, JsonObject, JsonObject]] = []
    for prior in events:
        prior_payload = prior.get("payload")
        prior_sequence = prior.get("sequence")
        if (
            prior.get("kind") != "llm_tool_call"
            or not isinstance(prior_payload, dict)
            or type(prior_sequence) is not int
            or prior_payload.get("session_id") != session
        ):
            continue
        prior_data = prior_payload.get("data")
        if isinstance(prior_data, dict) and prior_data.get("call_id") == call_id:
            calls.append((prior_sequence, prior_payload, prior_data))
    content = result.get("content")
    if (
        len(calls) != 1
        or calls[0][0] >= sequence
        or calls[0][1].get("context_id") != context
        or calls[0][2].get("name") != "firmware_identity_check"
        or result.get("is_error") is not False
        or not isinstance(content, str)
    ):
        raise ValueError("identity result is failed, ambiguous or does not match its call")
    if "[REDACTED:" in content:
        raise ValueError("identity result is redacted")
    try:
        envelope = json.loads(content)
    except json.JSONDecodeError as error:
        raise ValueError("identity result is unavailable or redacted") from error
    if not isinstance(envelope, dict) or envelope.get("truncated") is not False:
        raise ValueError("identity result is unavailable or truncated")
    measurement = envelope.get("result")
    if not isinstance(measurement, dict):
        raise ValueError("identity measurement is unavailable")
    executables = measurement.get("executables")
    compared = measurement.get("compared_bytes")
    total = measurement.get("total_loadable_bytes")
    reasons = measurement.get("verdict_reasons")
    if (
        measurement.get("verdict") not in ("confirmed", "partial", "divergent", "unverifiable")
        or not isinstance(executables, list)
        or not isinstance(reasons, list)
        or not all(isinstance(reason, str) for reason in reasons)
        or type(measurement.get("executables_truncated")) is not bool
        or not isinstance(measurement.get("target_read"), dict)
        or type(compared) is not int
        or type(total) is not int
    ):
        raise ValueError("identity measurement does not uniquely match the ELF or is incomplete")
    matching = [
        entry for entry in executables if isinstance(entry, dict) and entry.get("sha256") == digest
    ]
    if (
        len(matching) != 1
        or not isinstance(matching[0].get("regions"), list)
        or type(matching[0].get("regions_truncated")) is not bool
    ):
        raise ValueError("identity measurement does not uniquely match the ELF or is incomplete")
    if not 0 <= compared <= total:
        raise ValueError("identity measurement contains inconsistent coverage")
    retained = json.dumps(
        {
            "dossier": metadata.get("id"),
            "event": sequence,
            "at": event.get("created_at"),
            "session": session,
            "context": context,
            "call": call_id,
            "measurement": measurement,
        },
        sort_keys=True,
        ensure_ascii=True,
    )
    return Evidence(
        "firmware",
        f"{component}/identity/{session}/{call_id}",
        (
            AuditArtifact(component, image_id, digest),
            AuditArtifact(
                component,
                f"dossier event {sequence}",
                hashlib.sha256(content.encode()).hexdigest(),
            ),
        ),
        f"Verdict {measurement['verdict']}; {compared}/{total} loadable bytes compared. "
        "Measurement covers only compared regions at the recorded time; verdict applies to all loaded ELFs. "
        + retained,
    )


class ProductSession:
    """Operate on the product journal of the selected dashboard project."""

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

    async def select_project(self, project: SavedProject) -> None:
        """Select the product journal of a validated named project."""
        async with self._lock:
            path = project.database.resolve()
            product = await asyncio.to_thread(store.load, path)
            self._active = path, product

    async def execute(
        self,
        args: list[str],
        audit: AuditContextManager,
        workspace: FirmwareWorkspace,
        client: RpcRequester,
        dossier: tuple[JsonObject, list[JsonObject]] | None = None,
        *,
        expected_path: Path | None = None,
        saved_project: SavedProject | None = None,
    ) -> str:
        """Serialize operator commands and prevent cross-product writes."""
        async with self._lock:
            if expected_path is not None and self.path != expected_path:
                raise ValueError("product changed; reopen the project tab before continuing")
            return await self._execute(args, audit, workspace, client, dossier, saved_project)

    async def _execute(
        self,
        args: list[str],
        audit: AuditContextManager,
        workspace: FirmwareWorkspace,
        client: RpcRequester,
        dossier: tuple[JsonObject, list[JsonObject]] | None,
        saved_project: SavedProject | None,
    ) -> str:
        match args:
            case [] | ["help"]:
                return HELP
            case ["create" | "open" | "close", *_]:
                raise ValueError("use project create or project select to select a project")
        if self._active is None:
            raise ValueError("use project create or project select first")
        if (
            len(args) >= 3
            and args[0] == "attach"
            and args[1] in {"firmware", "analysis", "instruction", "correlate", "identity"}
            and args[2].isascii()
            and args[2].isdigit()
        ):
            image = await asyncio.to_thread(workspace.resolve_image, args[2])
            if image is None:
                raise ValueError("unknown firmware image")
            args = [*args[:2], image.image_id, *args[3:]]
        path, project = self._active
        action: AuditAction
        match args:
            case ["threat", *params]:
                return await asyncio.to_thread(_threat_command, path, project, params)
            case ["attach", "target", label]:
                action = _target(await audit.refresh(client), label)
            case ["attach", "project" | "sources" as kind]:
                action = _project(audit.project, kind)
            case ["attach", "identity", image_id, component, sequence]:
                action = await asyncio.to_thread(
                    _identity, image_id, component, int(sequence), workspace, dossier
                )
            case ["attach", "project-firmware", link_id]:
                if saved_project is None or saved_project.database.resolve() != path:
                    raise ValueError("selected named project changed; reload it before continuing")
                action = await asyncio.to_thread(
                    _project_firmware_evidence, saved_project, int(link_id)
                )
            case ["attach", "project-correlate", *params]:
                if saved_project is None or saved_project.database.resolve() != path:
                    raise ValueError("selected named project changed; reload it before continuing")
                action = await asyncio.to_thread(
                    _project_correlate, saved_project, params, workspace, audit.project
                )
            case ["attach", *params]:
                action = await asyncio.to_thread(_local, params, workspace, audit.project)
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
                indexes = tuple(int(value) for value in index.split(","))
                note = SecurityFinding(
                    key,
                    indexes[0],
                    reviewer,
                    level,
                    severity,
                    confidence,
                    summary,
                    impact,
                    limits,
                    advice,
                )
                action = (
                    CorroboratedFinding(**asdict(note), supporting_evidence_ids=indexes[1:])
                    if len(indexes) > 1
                    else note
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
                detail = {
                    "observation": finding,
                    "evidence": asdict(project.records[evidence_id - 1]),
                }
                supporting = finding.get("supporting_evidence_ids")
                if isinstance(supporting, tuple):
                    detail["supporting_evidence"] = {
                        index: asdict(project.records[index - 1]) for index in supporting
                    }
                return json.dumps(detail, indent=2)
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
