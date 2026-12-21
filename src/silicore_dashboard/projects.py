# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Named, private dashboard projects and their historical local context."""

from contextlib import closing
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sqlite3

from silicore_audit.model import AuditProject
from silicore_audit import store as product_store

from .audit import ProjectContext
from .llm.contracts import JsonObject
from .llm.store import ContextStore

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
_DATABASE = "project.sqlite"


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
