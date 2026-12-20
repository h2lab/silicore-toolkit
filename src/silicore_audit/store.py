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
    RegisterReference,
    Review,
    SecurityFinding,
)


def create(path: Path, project: AuditProject) -> None:
    """Create a new release journal without overwriting an existing file."""
    if project.records:
        raise ValueError("expected a new product")
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN")
        db.execute("CREATE TABLE product_v1 (name TEXT, version TEXT)")
        db.execute("INSERT INTO product_v1 VALUES (?, ?)", (project.name, project.version))
        db.execute("CREATE TABLE records (id INTEGER PRIMARY KEY, at TEXT, action TEXT)")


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
                if location is None:
                    if elf is not None:
                        raise ValueError("ELF evidence requires an analysis location")
                    action = Evidence(
                        artifacts=tuple(AuditArtifact(**a) for a in artifacts), **data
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
                        action = AnalysisEvidence(
                            artifacts=artifact_items, location=parsed_location, **data
                        )
                    else:
                        if not isinstance(elf, dict):
                            raise ValueError("invalid ELF correlation")
                        elf["symbols"] = tuple(elf["symbols"])
                        elf["locations"] = tuple(ElfLocation(**item) for item in elf["locations"])
                        elf["limitations"] = tuple(elf["limitations"])
                        action = ElfAnalysisEvidence(
                            artifacts=artifact_items,
                            location=parsed_location,
                            elf=ElfAddressEvidence(**elf),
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
