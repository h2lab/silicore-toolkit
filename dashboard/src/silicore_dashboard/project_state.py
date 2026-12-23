# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Persistent, project-local firmware and SVD review state."""

from contextlib import closing
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from uuid import uuid4

from silicore_analysis import HardwareRuleSet, MemoryReference

from .analysis.provider import _write_immutable_result
from .firmware import FirmwareWorkspace
from .llm.contracts import JsonObject, JsonValue
from .llm.context import parse_target_context
from .llm.contracts import TargetContext
from .llm.firmware_evidence import validate_svd_snapshot
from .llm.skills.loader import parse_hardware_rules
from .projects import SavedProject, _validate_project_identity
from .reverse import ReverseSnapshot, TargetSvd, load_reverse_snapshot, verify_reverse_sources

_STATE = "dashboard_analysis_state_v1"
_EVENTS = "dashboard_analysis_events_v1"
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class SavedReview:
    """A verified saved reverse and its call-graph entry."""

    snapshot: ReverseSnapshot
    entry: int | None
    description: str


def _read(saved: SavedProject, key: str) -> object:
    with closing(sqlite3.connect(saved.database.absolute().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        _validate_project_identity(db, saved)
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (_STATE,)
        ).fetchone():
            return None
        row = db.execute(f"SELECT value FROM {_STATE} WHERE key=?", (key,)).fetchone()
        if row is None:
            return None
        try:
            return json.loads(row[0])
        except (TypeError, ValueError) as error:
            raise ValueError(f"invalid project {key} state") from error


def _write(saved: SavedProject, key: str, value: JsonObject) -> None:
    encoded = json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    with closing(sqlite3.connect(saved.database.absolute().as_uri() + "?mode=rw", uri=True)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            _validate_project_identity(db, saved)
            db.execute(
                f"CREATE TABLE IF NOT EXISTS {_STATE} (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            db.execute(
                f"INSERT INTO {_STATE} VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, encoded),
            )


def save_discovery_context(saved: SavedProject, context: TargetContext) -> None:
    """Save a target discovery snapshot as historical project evidence.

    Parameters
    ----------
    saved : SavedProject
        Project receiving the snapshot.
    context : TargetContext
        Validated target and memory-map context.
    """
    value = json.loads(json.dumps(asdict(context)))
    parse_target_context(value)
    _write(saved, "target_context", value)


def load_discovery_context(saved: SavedProject) -> TargetContext | None:
    """Restore historical discovery, not an active target connection.

    Parameters
    ----------
    saved : SavedProject
        Project whose snapshot is requested.

    Returns
    -------
    TargetContext or None
        Stored discovery or None when no snapshot exists.
    """
    value = _read(saved, "target_context")
    return None if value is None else parse_target_context(value)


def record_project_operation(
    saved: SavedProject, command: str, outcome: str, data: JsonObject
) -> None:
    """Record a manual firmware or SVD operation independently of audit sessions."""
    payload = json.dumps(data, ensure_ascii=True, separators=(",", ":"))
    with closing(sqlite3.connect(saved.database.absolute().as_uri() + "?mode=rw", uri=True)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            _validate_project_identity(db, saved)
            db.execute(
                f"CREATE TABLE IF NOT EXISTS {_EVENTS} "
                "(id INTEGER PRIMARY KEY, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "command TEXT NOT NULL, outcome TEXT NOT NULL, data TEXT NOT NULL)"
            )
            db.execute(
                f"INSERT INTO {_EVENTS} (command, outcome, data) VALUES (?, ?, ?)",
                (command, outcome, payload),
            )


def project_operation_history(saved: SavedProject, offset: int = 0) -> JsonObject:
    """Return one page of manual and agent firmware/SVD operations."""
    if offset < 0:
        raise ValueError("history offset must be non-negative")
    with closing(sqlite3.connect(saved.database.absolute().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        _validate_project_identity(db, saved)
        return _history_page(db, offset)


def _history_page(db: sqlite3.Connection, offset: int) -> JsonObject:
    has_manual = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (_EVENTS,)
    ).fetchone()
    manual = (
        f"SELECT 'manual' AS source, created_at, id AS ordering, command AS name, "
        f"outcome, data AS request, NULL AS result, NULL AS session_id FROM {_EVENTS}"
        if has_manual
        else "SELECT 'manual' AS source, '' AS created_at, 0 AS ordering, '' AS name, "
        "'' AS outcome, '{}' AS request, NULL AS result, NULL AS session_id WHERE 0"
    )
    query = (
        "SELECT * FROM (" + manual + " UNION ALL SELECT 'tool', e.created_at, e.sequence, "
        "json_extract(e.payload, '$.name'), '', e.payload, "
        "(SELECT r.payload FROM entries r WHERE r.session_id=e.session_id "
        "AND r.kind='tool_result' AND r.sequence>e.sequence "
        "AND json_extract(r.payload, '$.call_id')=json_extract(e.payload, '$.call_id') "
        "ORDER BY r.sequence LIMIT 1), e.session_id "
        "FROM entries e WHERE e.kind='tool_call' AND "
        "(json_extract(e.payload, '$.name') GLOB 'firmware_*' OR "
        "json_extract(e.payload, '$.name') GLOB 'svd_*' OR "
        "json_extract(e.payload, '$.name') GLOB 'project_firmware_*' OR "
        "json_extract(e.payload, '$.name') IN "
        "('investigation_firmware', 'project_camelot_exchange'))) "
        "ORDER BY julianday(created_at) DESC, source, session_id, ordering DESC LIMIT 101 OFFSET ?"
    )
    rows = db.execute(query, (offset,)).fetchall()
    items: list[JsonValue] = []
    for source, created_at, ordering, name, outcome, request, result, session_id in rows[:100]:
        try:
            items.append(
                {
                    "source": source,
                    "created_at": created_at,
                    "sequence": ordering,
                    "session_id": session_id,
                    "name": name,
                    "outcome": outcome if source == "manual" else None,
                    "data": json.loads(request),
                    "result": None if result is None else json.loads(result),
                }
            )
        except (TypeError, ValueError) as error:
            raise ValueError("invalid project operation history") from error
    return {"items": items, "next_offset": offset + 100 if len(rows) > 100 else None}


def export_project_history(saved: SavedProject, destination: Path) -> int:
    """Export all firmware/SVD history without overwriting an existing file."""
    count = 0
    created = False
    try:
        with (
            closing(
                sqlite3.connect(saved.database.absolute().as_uri() + "?mode=ro", uri=True)
            ) as db,
            open(
                destination,
                "x",
                encoding="utf-8",
                opener=lambda path, flags: os.open(path, flags, 0o600),
            ) as output,
        ):
            created = True
            db.execute("BEGIN")
            _validate_project_identity(db, saved)
            output.write("[\n")
            offset = 0
            while True:
                page = _history_page(db, offset)
                items = page["items"]
                if not isinstance(items, list):
                    raise ValueError("invalid project operation history page")
                for item in items:
                    if count:
                        output.write(",\n")
                    json.dump(item, output, ensure_ascii=True)
                    count += 1
                next_offset = page["next_offset"]
                if next_offset is None:
                    break
                if not isinstance(next_offset, int):
                    raise ValueError("invalid project operation history cursor")
                offset = next_offset
            output.write("\n]\n")
    except FileExistsError:
        raise
    except (OSError, ValueError, sqlite3.Error):
        if created:
            destination.unlink(missing_ok=True)
        raise
    return count


def save_selected_firmware(saved: SavedProject, image_id: str) -> None:
    """Persist the firmware selected within this project."""
    _write(saved, "firmware", {"image_id": image_id})


def clear_selected_firmware(saved: SavedProject, image_id: str) -> None:
    """Clear the selected firmware when it is the image being removed.

    Parameters
    ----------
    saved : SavedProject
        Project whose selected firmware state is updated.
    image_id : str
        Identifier of the firmware image being removed.

    Raises
    ------
    ValueError
        If the project identity or saved firmware state is invalid.
    sqlite3.Error
        If the project database cannot be updated.
    """
    with closing(sqlite3.connect(saved.database.absolute().as_uri() + "?mode=rw", uri=True)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            _validate_project_identity(db, saved)
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (_STATE,)
            ).fetchone():
                return
            row = db.execute(f"SELECT value FROM {_STATE} WHERE key='firmware'").fetchone()
            if row is None:
                return
            try:
                value = json.loads(row[0])
            except (TypeError, ValueError) as error:
                raise ValueError("invalid project firmware state") from error
            if isinstance(value, dict) and value.get("image_id") == image_id:
                db.execute(f"DELETE FROM {_STATE} WHERE key='firmware'")


def saved_review_references_firmware(saved: SavedProject, image_id: str) -> bool:
    """Return whether the project's saved reverse review references an image.

    Parameters
    ----------
    saved : SavedProject
        Project whose saved review is inspected.
    image_id : str
        Exact firmware image identifier.

    Returns
    -------
    bool
        Whether the saved review refers to the image.

    Raises
    ------
    ValueError
        If the project identity or saved review is invalid.
    sqlite3.Error
        If the project database cannot be read.
    """
    value = _read(saved, "reverse")
    if value is None:
        return False
    image_reference: object = value.get("image_id") if isinstance(value, dict) else None
    if not isinstance(image_reference, str):
        raise ValueError("invalid saved reverse")
    return image_reference == image_id


def load_selected_firmware(saved: SavedProject) -> str | None:
    """Restore the selected firmware, rejecting missing or invalid images."""
    value = _read(saved, "firmware")
    if value is None:
        return None
    if not isinstance(value, dict) or not isinstance(value.get("image_id"), str):
        raise ValueError("invalid project firmware selection")
    image = FirmwareWorkspace(saved.firmware).get_image(value["image_id"])
    if image is None:
        raise ValueError(f"selected project firmware is missing: {value['image_id']}")
    return image.image_id


def _svd_path(saved: SavedProject, digest: str) -> Path:
    if _DIGEST.fullmatch(digest) is None:
        raise ValueError("invalid saved SVD digest")
    directory = saved.directory / "svd"
    if directory.is_symlink():
        raise ValueError("project SVD directory must not be a symbolic link")
    path = directory / f"{digest}.svd"
    if path.is_symlink():
        raise ValueError("project SVD must not be a symbolic link")
    return path


def _copy_svd(saved: SavedProject, source: Path, digest: str) -> Path:
    path = _svd_path(saved, digest)
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("SVD changed before it could be saved in the project")
    path.parent.mkdir(mode=0o700, exist_ok=True)
    if path.exists():
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("saved project SVD does not match its digest")
    else:
        temporary = path.with_name(f".{uuid4().hex}.tmp")
        try:
            with temporary.open("xb") as output:
                output.write(data)
            temporary.replace(path)
        except OSError:
            temporary.unlink(missing_ok=True)
            raise
    return path


def save_local_svd(saved: SavedProject, source: Path, digest: str) -> Path:
    """Copy the selected SVD into the project and persist its identity."""
    path = _copy_svd(saved, source, digest)
    _write(saved, "svd", {"sha256": digest})
    return path


def load_local_svd(saved: SavedProject) -> tuple[Path, str] | None:
    """Restore a project-owned SVD, verifying its content."""
    value = _read(saved, "svd")
    if value is None:
        return None
    if isinstance(value, dict) and value.get("target") is not None:
        return None
    if not isinstance(value, dict) or not isinstance(value.get("sha256"), str):
        raise ValueError("invalid project SVD selection")
    digest = value["sha256"]
    path = _svd_path(saved, digest)
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError("saved project SVD does not match its digest")
    return path, digest


def save_target_svd(saved: SavedProject, target: TargetSvd) -> None:
    """Persist a target SVD as historical evidence, not a live target connection."""
    _write(
        saved,
        "svd",
        {
            "target": {
                "device": json.loads(json.dumps(target.device)),
                "sha256": target.sha256,
                "context_id": target.context_id,
            }
        },
    )


def load_target_svd(saved: SavedProject) -> TargetSvd | None:
    """Restore a validated historical target SVD."""
    value = _read(saved, "svd")
    if value is None or (isinstance(value, dict) and value.get("target") is None):
        return None
    if not isinstance(value, dict) or not isinstance(value.get("target"), dict):
        raise ValueError("invalid project target SVD")
    target = value["target"]
    if not isinstance(target.get("context_id"), str):
        raise ValueError("invalid project target SVD context")
    device, digest = validate_svd_snapshot(
        {"schema_version": 1, "device": target.get("device"), "sha256": target.get("sha256")}
    )
    return TargetSvd(device, digest, target["context_id"])


def _rules_document(rules: HardwareRuleSet) -> JsonObject:
    return {
        "schema_version": 1,
        "skill_id": rules.skill_id,
        "device_patterns": list(rules.device_patterns),
        "rules": [
            {
                "id": rule.rule_id,
                "peripheral_patterns": list(rule.peripheral_patterns),
                "required_register_groups": [
                    list(group) for group in rule.required_register_groups
                ],
                "required_operation": rule.required_operation,
                "minimum_accesses": rule.minimum_accesses,
                "name_template": rule.name_template,
                "role": rule.role,
            }
            for rule in rules.rules
        ],
    }


def _archive_result(source: Path, destination: Path, digest: str) -> None:
    if source.parent.is_symlink() or source.is_symlink() or destination.is_symlink():
        raise ValueError("firmware analysis paths must not be symbolic links")
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("firmware analysis changed before saving the review")
    _write_immutable_result(destination, data)


def save_review(
    saved: SavedProject,
    snapshot: ReverseSnapshot,
    entry: int | None,
    description: str,
    references: tuple[tuple[int, MemoryReference], ...],
    target_svd: TargetSvd | None,
    rules: tuple[HardwareRuleSet, ...],
) -> None:
    """Save inputs needed to reconstruct the last reverse without rescanning firmware."""
    verify_reverse_sources(snapshot)
    if snapshot.image.directory.parent.resolve() != saved.firmware.resolve():
        raise ValueError("reverse image does not belong to the selected project")
    directory = snapshot.image.directory / "analysis"
    provider = snapshot.analysis.provider
    _archive_result(
        directory / f"{provider}-v1.json",
        directory / f"{provider}-snapshot-{snapshot.result_sha256}.json",
        snapshot.result_sha256,
    )
    if snapshot.include_indirect:
        assert snapshot.indirect_sha256 is not None
        _archive_result(
            directory / f"{provider}-indirect-v1.json",
            directory / f"{provider}-indirect-snapshot-{snapshot.indirect_sha256}.json",
            snapshot.indirect_sha256,
        )
    if snapshot.svd_path is not None:
        assert snapshot.svd_sha256 is not None
        _copy_svd(saved, snapshot.svd_path, snapshot.svd_sha256)
    target: JsonObject | None = None
    if target_svd is not None:
        target = {
            "device": json.loads(json.dumps(target_svd.device)),
            "sha256": target_svd.sha256,
            "context_id": target_svd.context_id,
        }
    _write(
        saved,
        "reverse",
        {
            "image_id": snapshot.image.image_id,
            "provider": snapshot.analysis.provider,
            "analysis_sha256": snapshot.result_sha256,
            "svd_sha256": snapshot.svd_sha256,
            "svd_model_sha256": snapshot.svd_model_sha256,
            "local_svd": snapshot.svd_path is not None,
            "target_svd": target,
            "indirect": snapshot.include_indirect,
            "indirect_sha256": snapshot.indirect_sha256,
            "reference_sha256": snapshot.reference_sha256,
            "references": [
                [function, ref.source, ref.target, ref.kind] for function, ref in references
            ],
            "limitations": list(snapshot.reference_limitations),
            "rules": [_rules_document(rule) for rule in rules],
            "entry": entry,
            "description": description,
        },
    )
    save_selected_firmware(saved, snapshot.image.image_id)


def load_review(saved: SavedProject) -> SavedReview | None:
    """Restore and validate the last reverse, including its SVD, MMIO and CFG evidence."""
    value = _read(saved, "reverse")
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("invalid saved reverse")
    image_id, provider = value.get("image_id"), value.get("provider")
    entry, description = value.get("entry"), value.get("description")
    references, limitations, rules = (
        value.get("references"),
        value.get("limitations"),
        value.get("rules"),
    )
    if (
        not isinstance(image_id, str)
        or not isinstance(provider, str)
        or (entry is not None and type(entry) is not int)
        or not isinstance(description, str)
        or not isinstance(references, list)
        or not isinstance(limitations, list)
        or not all(isinstance(item, str) for item in limitations)
        or not isinstance(rules, list)
        or type(value.get("local_svd")) is not bool
        or type(value.get("indirect")) is not bool
    ):
        raise ValueError("invalid saved reverse inputs")
    parsed_references = []
    for item in references:
        if (
            not isinstance(item, list)
            or len(item) != 4
            or any(type(number) is not int for number in item[:3])
            or not isinstance(item[3], str)
        ):
            raise ValueError("invalid saved reverse memory reference")
        parsed_references.append((item[0], MemoryReference(item[1], item[2], item[3])))
    parsed_rules = []
    for item in rules:
        if not isinstance(item, dict) or not isinstance(item.get("skill_id"), str):
            raise ValueError("invalid saved reverse hardware rules")
        parsed_rules.append(parse_hardware_rules(item, item["skill_id"]))
    image = FirmwareWorkspace(saved.firmware).get_image(image_id)
    if image is None:
        raise ValueError(f"saved reverse firmware is missing: {image_id}")
    svd_path = None
    if value["local_svd"]:
        digest = value.get("svd_sha256")
        if not isinstance(digest, str):
            raise ValueError("invalid saved reverse SVD digest")
        svd_path = _svd_path(saved, digest)
    target = value.get("target_svd")
    target_svd = None
    if target is not None:
        if not isinstance(target, dict) or not isinstance(target.get("context_id"), str):
            raise ValueError("invalid saved target SVD")
        device, digest = validate_svd_snapshot(
            {"schema_version": 1, "device": target.get("device"), "sha256": target.get("sha256")}
        )
        target_svd = TargetSvd(device, digest, target["context_id"])
    analysis_digest = value.get("analysis_sha256")
    indirect_digest = value.get("indirect_sha256")
    if not isinstance(analysis_digest, str) or (
        value["indirect"] and not isinstance(indirect_digest, str)
    ):
        raise ValueError("invalid saved reverse analysis digests")
    snapshot = load_reverse_snapshot(
        image,
        provider,
        svd_path,
        None,
        value["indirect"],
        target_svd,
        tuple(parsed_references),
        tuple(limitations),
        tuple(parsed_rules),
        analysis_digest,
        indirect_digest if isinstance(indirect_digest, str) else None,
    )
    for field in (
        "analysis_sha256",
        "svd_sha256",
        "svd_model_sha256",
        "indirect_sha256",
        "reference_sha256",
    ):
        actual = snapshot.result_sha256 if field == "analysis_sha256" else getattr(snapshot, field)
        if actual != value.get(field):
            raise ValueError(f"saved reverse {field} changed; rerun firmware reverse")
    return SavedReview(snapshot, entry, description)
