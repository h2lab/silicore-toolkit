# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Named, private dashboard projects and their historical local context."""

from contextlib import closing
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3

from silicore_audit.model import AuditProject
from silicore_audit.threat import ThreatModel
from silicore_audit import store as product_store

from .audit import ProjectContext
from .llm.contracts import JsonObject
from .llm.store import ContextStore

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
_DATABASE = "project.sqlite"
_THREAT_SELECTION = "dashboard_threat_selection_v1"


@dataclass(frozen=True)
class SavedProject:
    """Local project metadata; the source and target have not been revalidated."""

    name: str
    directory: Path
    snapshot: JsonObject

    @property
    def database(self) -> Path:
        """Return the shared product and conversation journal."""
        return self.directory / _DATABASE

    @property
    def firmware(self) -> Path:
        """Return this project's firmware workspace."""
        return self.directory / "firmware"


def _validate_project_identity(db: sqlite3.Connection, saved: SavedProject) -> None:
    rows = db.execute("SELECT name, snapshot FROM dashboard_project_v1").fetchall()
    if len(rows) != 1 or rows[0][0] != saved.name or json.loads(rows[0][1]) != saved.snapshot:
        raise ValueError("project context changed; reload the project")


def _read_threat_selection(db: sqlite3.Connection) -> str | None:
    exists = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (_THREAT_SELECTION,)
    ).fetchone()
    if exists is None:
        return None
    rows = db.execute(f"SELECT singleton, model_id FROM {_THREAT_SELECTION}").fetchall()
    if not rows:
        return None
    if len(rows) != 1 or rows[0][0] != 1 or not isinstance(rows[0][1], str) or not rows[0][1]:
        raise ValueError("invalid project threat model selection")
    return rows[0][1]


def project_threat_models(
    saved: SavedProject,
) -> tuple[tuple[ThreatModel, ...], ThreatModel | None]:
    """Read the latest revision of each model and the selection in one transaction.

    Parameters
    ----------
    saved : SavedProject
        Selected named project.

    Returns
    -------
    tuple[tuple[ThreatModel, ...], ThreatModel or None]
        Latest revisions ordered by identifier and the selected model, if any.

    Raises
    ------
    ValueError
        If the project, selection or model histories are invalid.
    """
    with closing(sqlite3.connect(saved.database.absolute().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        _validate_project_identity(db, saved)
        selected_id = _read_threat_selection(db)
        models = product_store.read_threat_models(db)
        latest = {model.model_id: model for model in models}
        selected = latest.get(selected_id) if selected_id is not None else None
        if selected_id is not None and (
            selected is None
            or any(
                model.rtos != saved.snapshot["rtos"]
                for model in models
                if model.model_id == selected_id
            )
        ):
            raise ValueError("selected threat model is missing or does not match the project RTOS")
        return tuple(latest.values()), selected


def current_threat_model(saved: SavedProject) -> ThreatModel | None:
    """Read the selected model's latest revision from one consistent project snapshot.

    Parameters
    ----------
    saved : SavedProject
        Selected named project.

    Returns
    -------
    ThreatModel or None
        Latest validated revision, or None when no model has been selected.

    Raises
    ------
    ValueError
        If the project, selection or its model history is invalid.
    """
    return project_threat_models(saved)[1]


def select_threat_model(saved: SavedProject, model_id: str) -> ThreatModel:
    """Persist an existing model selection, following its latest revision.

    Parameters
    ----------
    saved : SavedProject
        Selected named project.
    model_id : str
        Identifier of an existing model for the same RTOS.

    Returns
    -------
    ThreatModel
        Selected latest revision at the time of the transaction.

    Raises
    ------
    ValueError
        If the project or model is invalid.
    """
    if not isinstance(model_id, str) or not model_id.strip():
        raise ValueError("threat model identifier is required")
    with closing(sqlite3.connect(saved.database.absolute().as_uri() + "?mode=rw", uri=True)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            _validate_project_identity(db, saved)
            models = product_store.read_threat_models(db)
            selected = [model for model in models if model.model_id == model_id]
            if not selected:
                raise ValueError("unknown threat model")
            if any(model.rtos != saved.snapshot["rtos"] for model in selected):
                raise ValueError("threat model RTOS does not match the project")
            db.execute(
                f"CREATE TABLE IF NOT EXISTS {_THREAT_SELECTION} "
                "(singleton INTEGER PRIMARY KEY CHECK (singleton = 1), model_id TEXT NOT NULL)"
            )
            rows = db.execute(f"SELECT singleton FROM {_THREAT_SELECTION}").fetchall()
            if len(rows) > 1 or (rows and rows[0][0] != 1):
                raise ValueError("invalid project threat model selection")
            db.execute(
                f"INSERT INTO {_THREAT_SELECTION} VALUES (1, ?) "
                "ON CONFLICT(singleton) DO UPDATE SET model_id = excluded.model_id",
                (model_id,),
            )
            return max(selected, key=lambda model: model.version)


class Projects:
    """Create and discover named projects beneath one private directory."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = root or Path.home() / ".silicore-toolkit" / "projects"

    def _directory(self, name: str) -> Path:
        if not _NAME.fullmatch(name):
            raise ValueError("project name must contain only ASCII letters, digits, '-' or '_'")
        if self.root.is_symlink():
            raise ValueError("project root must not be a symbolic link")
        directory = self.root / name
        if directory.is_symlink():
            raise ValueError("project directory must not be a symbolic link")
        return directory

    def create(self, name: str, version: str, project: ProjectContext) -> SavedProject:
        """Create a project without overwriting an existing project or journal."""
        if not version.strip():
            raise ValueError("product version is required")
        directory = self._directory(name)
        self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
        directory.mkdir(mode=0o700)
        (directory / "firmware").mkdir(mode=0o700)
        database = directory / _DATABASE
        os.close(os.open(database, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        snapshot = project.to_json()
        with ContextStore(database):
            product_store.initialize(database, AuditProject(name, version))
            with closing(sqlite3.connect(database)) as db, db:
                db.execute(
                    "CREATE TABLE dashboard_project_v1 "
                    "(name TEXT NOT NULL, snapshot TEXT NOT NULL)"
                )
                db.execute(
                    "INSERT INTO dashboard_project_v1 VALUES (?, ?)",
                    (name, json.dumps(snapshot, allow_nan=False)),
                )
        return SavedProject(name, directory, snapshot)

    def load(self, name: str) -> SavedProject:
        """Validate and read saved metadata without reconnecting to a target."""
        directory = self._directory(name)
        database = directory / _DATABASE
        if database.is_symlink():
            raise ValueError("project database must not be a symbolic link")
        firmware = directory / "firmware"
        if firmware.is_symlink() or not firmware.is_dir():
            raise ValueError("project firmware workspace must be an existing directory, not a link")
        with closing(sqlite3.connect(database.absolute().as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute("SELECT name, snapshot FROM dashboard_project_v1").fetchall()
        if len(rows) != 1 or rows[0][0] != name:
            raise ValueError("invalid project identity")
        snapshot = json.loads(rows[0][1])
        if (
            not isinstance(snapshot, dict)
            or not isinstance(snapshot.get("rtos"), str)
            or not isinstance(snapshot.get("local_root"), str)
            or not isinstance(snapshot.get("components"), list)
        ):
            raise ValueError("invalid saved project context")
        product_store.load(database)
        product_store.load_threat_models(database)
        return SavedProject(name, directory, snapshot)

    def update(self, saved: SavedProject, project: ProjectContext) -> SavedProject:
        """Replace the historical snapshot after an explicit successful transfer."""
        snapshot = project.to_json()
        with closing(
            sqlite3.connect(saved.database.absolute().as_uri() + "?mode=rw", uri=True)
        ) as db:
            with db:
                db.execute("BEGIN IMMEDIATE")
                rows = db.execute("SELECT name, snapshot FROM dashboard_project_v1").fetchall()
                if (
                    len(rows) != 1
                    or rows[0][0] != saved.name
                    or json.loads(rows[0][1]) != saved.snapshot
                ):
                    raise ValueError("project context changed; reload the project before updating")
                db.execute(
                    "UPDATE dashboard_project_v1 SET snapshot = ?",
                    (json.dumps(snapshot, allow_nan=False),),
                )
        return SavedProject(saved.name, saved.directory, snapshot)

    def list(self) -> tuple[str, ...]:
        """Return project names; malformed project entries are reported on load."""
        if self.root.is_symlink():
            raise ValueError("project root must not be a symbolic link")
        if not self.root.exists():
            return ()
        return tuple(
            sorted(
                path.name
                for path in self.root.iterdir()
                if _NAME.fullmatch(path.name) and not path.is_symlink() and path.is_dir()
            )
        )

    def delete(self, name: str) -> None:
        """Delete a named project and its project-local data.

        Parameters
        ----------
        name : str
            Project name listed by :meth:`list`.

        Raises
        ------
        ValueError
            If the name is invalid, the project is missing, or its directory is a link.
        OSError
            If the project data cannot be removed.
        """
        directory = self._directory(name)
        if not directory.is_dir():
            raise ValueError(f"project not found: {name}")
        shutil.rmtree(directory)
