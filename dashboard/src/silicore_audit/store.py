# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Private, versioned product journals independent of conversation storage."""

from contextlib import closing
from dataclasses import asdict
import json
import os
from pathlib import Path
import sqlite3

from silicore_analysis.elf import ElfAddressEvidence, ElfLocation

from .model import (
    AnalysisEvidence,
    AnalysisLocation,
    AuditAction,
    AuditArtifact,
    AuditProject,
    CorroboratedFinding,
    Evidence,
    ElfAnalysisEvidence,
    ProjectElfAnalysisEvidence,
    ProjectFirmwareEvidence,
    RegisterReference,
    Review,
    SecurityFinding,
)
from .threat import (
    ComponentAssumption,
    Controllability,
    Fallibility,
    TaskAssignment,
    ThreatElement,
    ThreatElementKind,
    ThreatModel,
    Trust,
)

_THREAT_SCHEMA = """CREATE TABLE IF NOT EXISTS threat_models (
    model_id TEXT NOT NULL, version INTEGER NOT NULL, payload TEXT NOT NULL,
    PRIMARY KEY (model_id, version)
)"""


def create(path: Path, project: AuditProject) -> None:
    """Create a new release journal without overwriting an existing file."""
    if project.records:
        raise ValueError("expected a new product")
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    initialize(path, project)


def initialize(path: Path, project: AuditProject) -> None:
    """Initialize product tables in an existing empty or explicitly managed database."""
    if project.records:
        raise ValueError("expected a new product")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN")
        db.execute("CREATE TABLE product_v1 (name TEXT, version TEXT)")
        db.execute("INSERT INTO product_v1 VALUES (?, ?)", (project.name, project.version))
        db.execute("CREATE TABLE records (id INTEGER PRIMARY KEY, at TEXT, action TEXT)")
        db.execute(_THREAT_SCHEMA)


def _read(db: sqlite3.Connection) -> AuditProject:
    db.execute("PRAGMA trusted_schema=OFF")
    rows = db.execute("SELECT name, version FROM product_v1").fetchall()
    if len(rows) != 1:
        raise ValueError("invalid product journal")
    project = AuditProject(*rows[0])
    for index, at, raw in db.execute("SELECT id, at, action FROM records ORDER BY id"):
        if index != len(project.records) + 1 or not isinstance(at, str):
            raise ValueError("invalid product history")
        try:
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("invalid audit action")
            action: AuditAction
            if "kind" in data:
                artifacts = data.pop("artifacts")
                if not isinstance(artifacts, list):
                    raise ValueError("invalid audit artifacts")
                location = data.pop("location", None)
                elf = data.pop("elf", None)
                has_project_link = "project_link_id" in data or "project_name" in data
                project_link_id = data.pop("project_link_id", None)
                project_name = data.pop("project_name", None)
                if location is None:
                    if elf is not None:
                        raise ValueError("ELF evidence requires an analysis location")
                    artifact_items = tuple(AuditArtifact(**a) for a in artifacts)
                    if not has_project_link:
                        action = Evidence(artifacts=artifact_items, **data)
                    else:
                        action = ProjectFirmwareEvidence(
                            artifacts=artifact_items,
                            project_name=project_name,
                            project_link_id=project_link_id,
                            **data,
                        )
                else:
                    if not isinstance(location, dict):
                        raise ValueError("invalid analysis location")
                    location["operands"] = tuple(location["operands"])
                    location["unmatched"] = tuple(location["unmatched"])
                    location["registers"] = tuple(
                        RegisterReference(**item) for item in location["registers"]
                    )
                    artifact_items = tuple(AuditArtifact(**a) for a in artifacts)
                    parsed_location = AnalysisLocation(**location)
                    if elf is None:
                        if has_project_link:
                            raise ValueError(
                                "project instruction evidence requires ELF correlation"
                            )
                        action = AnalysisEvidence(
                            artifacts=artifact_items, location=parsed_location, **data
                        )
                    else:
                        if not isinstance(elf, dict):
                            raise ValueError("invalid ELF correlation")
                        elf["symbols"] = tuple(elf["symbols"])
                        elf["locations"] = tuple(ElfLocation(**item) for item in elf["locations"])
                        elf["limitations"] = tuple(elf["limitations"])
                        parsed_elf = ElfAddressEvidence(**elf)
                        if has_project_link:
                            action = ProjectElfAnalysisEvidence(
                                artifacts=artifact_items,
                                location=parsed_location,
                                elf=parsed_elf,
                                project_name=project_name,
                                project_link_id=project_link_id,
                                **data,
                            )
                        else:
                            action = ElfAnalysisEvidence(
                                artifacts=artifact_items,
                                location=parsed_location,
                                elf=parsed_elf,
                                **data,
                            )
            elif "classification" in data:
                if "supporting_evidence_ids" in data:
                    data["supporting_evidence_ids"] = tuple(data["supporting_evidence_ids"])
                    action = CorroboratedFinding(**data)
                else:
                    action = SecurityFinding(**data)
            else:
                action = Review(**data)
            project = project.append(action, at)
        except (TypeError, KeyError) as error:
            raise ValueError("invalid product record") from error
    return project


def load(path: Path) -> AuditProject:
    """Revalidate every historical decision before returning the release."""
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        return _read(db)


def record(path: Path, expected: AuditProject, action: AuditAction) -> AuditProject:
    """Append only if the auditor is still viewing the current revision."""
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if _read(db) != expected:
            raise ValueError("product changed; reopen the product before continuing")
        updated = expected.append(action)
        db.execute(
            "INSERT INTO records VALUES (?, ?, ?)",
            (len(updated.records), updated.records[-1].at, json.dumps(asdict(action))),
        )
        return updated


def save_threat_model(
    path: Path,
    model: ThreatModel,
    expected_version: int,
    *,
    expected_project: AuditProject | None = None,
) -> None:
    """Append a model revision to a product journal, rejecting concurrent changes.

    Parameters
    ----------
    path : Path
        Existing product journal.
    model : ThreatModel
        Revision to append.
    expected_version : int
        Previously observed revision, or zero when creating a model.
    expected_project : AuditProject | None
        Product revision currently shown to the auditor, if applicable.

    Raises
    ------
    ValueError
        If the journal, revision or concurrent state is invalid.
    """
    if type(expected_version) is not int or expected_version < 0:
        raise ValueError("expected version must be a non-negative integer")
    if model.version != expected_version + 1:
        raise ValueError("threat model version must follow the expected version")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        append_threat_model(db, model, expected_version, expected_project=expected_project)


def append_threat_model(
    db: sqlite3.Connection,
    model: ThreatModel,
    expected_version: int,
    *,
    expected_project: AuditProject | None = None,
) -> None:
    """Append a revision inside the caller's transaction.

    Parameters
    ----------
    db : sqlite3.Connection
        Open journal connection with a transaction controlled by the caller.
    model : ThreatModel
        New immutable model revision.
    expected_version : int
        Last observed revision, or zero when creating a model.
    expected_project : AuditProject or None
        Expected product state when checking an open product session.

    Raises
    ------
    ValueError
        If the journal, revision or concurrent state is invalid.
    """
    if type(expected_version) is not int or expected_version < 0:
        raise ValueError("expected version must be a non-negative integer")
    if model.version != expected_version + 1:
        raise ValueError("threat model version must follow the expected version")
    current_project = _read(db)
    if expected_project is not None and current_project != expected_project:
        raise ValueError("product changed; reopen the product before continuing")
    db.execute(_THREAT_SCHEMA)
    models = _read_threat_models(db)
    current = max((item.version for item in models if item.model_id == model.model_id), default=0)
    if current != expected_version:
        raise ValueError("threat model changed; reload before continuing")
    _validate_element_identities((*models, model))
    db.execute(
        "INSERT INTO threat_models VALUES (?, ?, ?)",
        (model.model_id, model.version, json.dumps(asdict(model))),
    )


def _validate_element_identities(models: tuple[ThreatModel, ...]) -> None:
    identities: dict[int, tuple[object, ...]] = {}
    for model in models:
        for element in model.elements:
            identity = (
                element.kind,
                element.name,
                element.subtype,
                element.origin,
                element.path,
                element.sha256,
                element.parent if element.kind == ThreatElementKind.ELF else None,
            )
            previous = identities.setdefault(element.identifier, identity)
            if previous != identity:
                raise ValueError("threat element identifier was reused")


def _read_threat_models(db: sqlite3.Connection) -> tuple[ThreatModel, ...]:
    exists = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'threat_models'"
    ).fetchone()
    if exists is None:
        return ()
    models = []
    versions: dict[str, int] = {}
    for model_id, version, raw in db.execute(
        "SELECT model_id, version, payload FROM threat_models ORDER BY model_id, version"
    ):
        try:
            data = json.loads(raw)
            required = {"model_id", "version", "name", "rtos", "components"}
            optional = {"tasks", "declaration_name", "declaration_sha256", "elements"}
            if (
                not isinstance(data, dict)
                or not required <= data.keys()
                or data.keys() - required - optional
            ):
                raise ValueError("invalid threat model fields")
            if not isinstance(data["components"], list):
                raise ValueError("invalid threat model components")
            tasks = data.get("tasks", [])
            if not isinstance(tasks, list) or not all(
                isinstance(item, dict) and set(item) == {"task", "application"} for item in tasks
            ):
                raise ValueError("invalid task assignments")
            components = []
            for item in data["components"]:
                if not isinstance(item, dict) or set(item) != {
                    "name",
                    "kind",
                    "trust",
                    "controllability",
                }:
                    raise ValueError("invalid component assumption fields")
                components.append(
                    ComponentAssumption(
                        item["name"],
                        item["kind"],
                        Trust(item["trust"]),
                        Controllability(item["controllability"]),
                    )
                )
            raw_elements = data.get("elements", [])
            fields = {
                "identifier",
                "kind",
                "name",
                "subtype",
                "origin",
                "trust",
                "controllability",
                "fallibility",
                "parent",
                "path",
                "sha256",
            }
            if not isinstance(raw_elements, list) or not all(
                isinstance(item, dict) and set(item) == fields for item in raw_elements
            ):
                raise ValueError("invalid threat elements")
            elements = tuple(
                ThreatElement(
                    item["identifier"],
                    ThreatElementKind(item["kind"]),
                    item["name"],
                    item["subtype"],
                    item["origin"],
                    None if item["trust"] is None else Trust(item["trust"]),
                    (
                        None
                        if item["controllability"] is None
                        else Controllability(item["controllability"])
                    ),
                    Fallibility(item["fallibility"]),
                    item["parent"],
                    item["path"],
                    item["sha256"],
                )
                for item in raw_elements
            )
            model = ThreatModel(
                data["model_id"],
                data["version"],
                data["name"],
                data["rtos"],
                tuple(components),
                tuple(TaskAssignment(**item) for item in tasks),
                data.get("declaration_name"),
                data.get("declaration_sha256"),
                elements,
            )
            if (model.model_id, model.version) != (model_id, version):
                raise ValueError("threat model identity does not match its journal key")
            if model.version != versions.get(model.model_id, 0) + 1:
                raise ValueError("threat model history has a missing revision")
            versions[model.model_id] = model.version
            models.append(model)
        except (TypeError, KeyError, json.JSONDecodeError) as error:
            raise ValueError("invalid threat model record") from error
    _validate_element_identities(tuple(models))
    return tuple(models)


def read_threat_models(db: sqlite3.Connection) -> tuple[ThreatModel, ...]:
    """Validate a product and read its threat models in the caller's transaction.

    Parameters
    ----------
    db : sqlite3.Connection
        Open journal connection with a transaction controlled by the caller.

    Returns
    -------
    tuple[ThreatModel, ...]
        Validated revisions ordered by identifier and revision.

    Raises
    ------
    ValueError
        If the product journal or a stored revision is invalid.
    """
    _read(db)
    return _read_threat_models(db)


def load_threat_models(path: Path) -> tuple[ThreatModel, ...]:
    """Read all model revisions from a product journal, including legacy journals.

    Parameters
    ----------
    path : Path
        Existing product journal.

    Returns
    -------
    tuple[ThreatModel, ...]
        Validated revisions ordered by identifier and revision.

    Raises
    ------
    ValueError
        If a stored revision or product journal is invalid.
    """
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        return read_threat_models(db)
