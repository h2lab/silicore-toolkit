# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Explicit links between project executables and firmware analysis snapshots."""

from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import sqlite3
import stat

from .analysis import AnalysisError
from .firmware import (
    MAX_FIRMWARE_FILE_SIZE,
    FirmwareImage,
    FirmwareWorkspace,
    firmware_input_digest,
)
from .llm.contracts import JsonObject, JsonValue
from .llm.firmware_evidence import load_firmware_analysis
from .projects import SavedProject

_TABLE = "dashboard_firmware_links_v1"


@dataclass(frozen=True)
class _Executable:
    kind: str
    component: str
    path: str
    sha256: str | None


def _executables(project: SavedProject) -> tuple[_Executable, ...]:
    components = project.snapshot.get("components")
    artifacts = project.snapshot.get("artifacts")
    if not isinstance(components, list) or not isinstance(artifacts, list):
        raise ValueError("invalid saved project components or artifacts")
    digests: dict[str, str] = {}
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise ValueError("invalid saved project artifact")
        path, digest = artifact.get("path"), artifact.get("sha256")
        if not isinstance(path, str) or not isinstance(digest, str) or path in digests:
            raise ValueError("invalid or duplicate saved project artifact")
        digests[path] = digest
    result: list[_Executable] = []
    for component in components:
        if not isinstance(component, dict):
            raise ValueError("invalid saved project component")
        kind, name, executables = (
            component.get("kind"),
            component.get("name"),
            component.get("executables"),
        )
        if (
            not isinstance(kind, str)
            or not isinstance(name, str)
            or not isinstance(executables, list)
            or not all(isinstance(item, str) for item in executables)
        ):
            raise ValueError("invalid saved project component executables")
        for path in executables:
            assert isinstance(path, str)
            if PurePosixPath(path).suffix.lower() == ".elf":
                result.append(_Executable(kind, name, path, digests.get(path)))
    if len(set(result)) != len(result):
        raise ValueError("duplicate saved project executable")
    return tuple(result)


def _local_status(project: SavedProject, executable: _Executable) -> tuple[str, str | None]:
    if executable.sha256 is None:
        return "not_transferred", "no transferred artifact digest was recorded"
    root = project.snapshot.get("local_root")
    relative = PurePosixPath(executable.path)
    if (
        not isinstance(root, str)
        or relative.is_absolute()
        or ".." in relative.parts
        or relative.as_posix() != executable.path
        or "\\" in executable.path
    ):
        return "unavailable", "invalid project artifact path"
    try:
        base = Path(root).resolve(strict=True)
        path = base.joinpath(*relative.parts).resolve(strict=True)
        path.relative_to(base)
        with path.open("rb") as source:
            before = source.fileno()
            info = os.fstat(before)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FIRMWARE_FILE_SIZE:
                return "unavailable", "artifact is not a supported regular file"
            digest = hashlib.sha256()
            size = 0
            for block in iter(lambda: source.read(1024 * 1024), b""):
                size += len(block)
                if size > MAX_FIRMWARE_FILE_SIZE:
                    return "unavailable", "artifact exceeds the maximum supported size"
                digest.update(block)
            after = os.fstat(before)
            if size != info.st_size or (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ):
                return "unavailable", "artifact changed during verification"
    except FileNotFoundError:
        return "missing", "local project artifact is missing"
    except (OSError, ValueError, RuntimeError) as error:
        return "unavailable", str(error)
    if digest.hexdigest() != executable.sha256:
        return "changed", "local artifact digest differs from the transferred artifact"
    return "current", None


def _workspace(project: SavedProject) -> FirmwareWorkspace:
    if project.firmware.is_symlink() or not project.firmware.is_dir():
        raise ValueError("project firmware workspace must be an existing directory, not a link")
    return FirmwareWorkspace(project.firmware)


def _elf_digest(image: FirmwareImage) -> str | None:
    artifacts = image.manifest["artifacts"]
    if len(artifacts) != 1 or artifacts[0]["format"] != "elf":
        return None
    return firmware_input_digest(image)


def _check_project(db: sqlite3.Connection, project: SavedProject) -> None:
    rows = db.execute("SELECT name, snapshot FROM dashboard_project_v1").fetchall()
    if len(rows) != 1 or rows[0][0] != project.name or json.loads(rows[0][1]) != project.snapshot:
        raise ValueError("project context changed; reload the project before continuing")


def _records(project: SavedProject) -> list[JsonObject]:
    if project.database.is_symlink():
        raise ValueError("project database must not be a symbolic link")
    with closing(
        sqlite3.connect(project.database.absolute().as_uri() + "?mode=ro", uri=True)
    ) as db:
        _check_project(db, project)
        exists = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (_TABLE,)
        ).fetchone()
        if exists is None:
            return []
        rows = db.execute(
            f"SELECT id, created_at, kind, component, artifact_path, artifact_sha256, "
            f"image_id, provider, analysis_sha256 FROM {_TABLE} ORDER BY id"
        ).fetchall()
    return [
        {
            "id": row[0],
            "created_at": row[1],
            "kind": row[2],
            "component": row[3],
            "artifact_path": row[4],
            "artifact_sha256": row[5],
            "image_id": row[6],
            "provider": row[7],
            "analysis_sha256": row[8],
        }
        for row in rows
    ]


def project_references_firmware(project: SavedProject, image_id: str) -> bool:
    """Return whether a saved project association references a firmware image.

    Parameters
    ----------
    project : SavedProject
        Project whose association journal is checked.
    image_id : str
        Exact firmware image identifier.

    Returns
    -------
    bool
        Whether any persisted association references the image.

    Raises
    ------
    ValueError
        If the project identity or association journal is invalid.
    OSError
        If the project database cannot be read.
    sqlite3.Error
        If the project database query fails.
    """
    return any(record["image_id"] == image_id for record in _records(project))


def project_firmware_inventory(project: SavedProject) -> JsonObject:
    """Return executable candidates and revalidated historical associations.

    Parameters
    ----------
    project : SavedProject
        Selected project whose saved context and firmware workspace are inspected.

    Returns
    -------
    JsonObject
        Executables, image candidates and saved links with explicit current statuses.

    Raises
    ------
    ValueError
        If the project context or firmware workspace is invalid. Invalid images are
        reported individually without hiding valid project images.
    OSError
        If the firmware workspace cannot be read.
    sqlite3.Error
        If the project database cannot be read.
    """
    executables = _executables(project)
    images, failures = _workspace(project).inspect_images()
    digests: dict[str, str | None] = {}
    by_id: dict[str, FirmwareImage] = {}
    for candidate in images:
        try:
            digests[candidate.image_id] = _elf_digest(candidate)
        except (OSError, ValueError) as error:
            failures[candidate.image_id] = str(error) or type(error).__name__
        else:
            by_id[candidate.image_id] = candidate
    statuses = {item: _local_status(project, item) for item in executables}
    entries: list[JsonValue] = [
        {
            "kind": item.kind,
            "component": item.component,
            "path": item.path,
            "sha256": item.sha256,
            "local_status": statuses[item][0],
            "local_reason": statuses[item][1],
            "matching_images": [
                image_id
                for image_id, digest in digests.items()
                if digest == item.sha256 and digest is not None
            ],
        }
        for item in executables
    ]
    links: list[JsonValue] = []
    for record in _records(project):
        matched = next(
            (
                item
                for item in executables
                if item.kind == record["kind"]
                and item.component == record["component"]
                and item.path == record["artifact_path"]
                and item.sha256 == record["artifact_sha256"]
            ),
            None,
        )
        image_id = record["image_id"]
        image = by_id.get(image_id) if isinstance(image_id, str) else None
        local_status, reason = statuses[matched] if matched is not None else ("changed", None)
        image_reason = failures.get(image_id) if isinstance(image_id, str) else None
        if image_reason is not None:
            status = "unavailable_image"
        elif image is None:
            status = "missing_image"
        elif matched is None or digests[image.image_id] != record["artifact_sha256"]:
            status = "changed"
        else:
            status = "current"
        if status == "current" and local_status != "current":
            status = "stale_artifact" if local_status == "changed" else "unavailable_artifact"
        provider, expected = record["provider"], record["analysis_sha256"]
        analysis_status = "not_selected"
        analysis_reason: str | None = None
        if isinstance(provider, str) and image is not None:
            try:
                _, actual = load_firmware_analysis(image, provider)
                analysis_status = "current" if actual == expected else "changed"
            except (OSError, ValueError, AnalysisError) as error:
                analysis_status = "unavailable"
                analysis_reason = str(error)
        elif isinstance(provider, str):
            analysis_status = "unavailable"
            analysis_reason = image_reason or "firmware image is missing"
        links.append(
            {
                **record,
                "status": status,
                "image_reason": image_reason,
                "local_status": local_status,
                "local_reason": reason,
                "analysis_status": analysis_status,
                "analysis_reason": analysis_reason,
            }
        )
    image_entries: list[JsonValue] = [
        {"image_id": image_id, "elf_sha256": digest} for image_id, digest in digests.items()
    ]
    image_entries.extend(
        {"image_id": image_id, "elf_sha256": None, "status": "unavailable", "reason": reason}
        for image_id, reason in failures.items()
    )
    return {
        "project": project.name,
        "executables": entries,
        "images": image_entries,
        "links": links,
        "limitation": "Artifact matches do not establish target identity or source build provenance.",
    }


def import_project_firmware(
    project: SavedProject, kind: str, component: str, artifact_path: str
) -> JsonObject:
    """Import one declared project ELF into its named firmware workspace.

    The operation does not analyze or associate the ELF. The auditor must
    explicitly select the imported image and create a link separately.

    Parameters
    ----------
    project : SavedProject
        Selected project whose declared ELF is imported.
    kind : str
        Declared component kind.
    component : str
        Declared component name.
    artifact_path : str
        Project-relative ELF path from the transferred manifest.

    Returns
    -------
    JsonObject
        Imported image identity and the project ELF digest.

    Raises
    ------
    ValueError
        If the selected artifact is undeclared, stale or not a valid ELF.
    OSError
        If the artifact or project firmware workspace cannot be read or written.
    sqlite3.Error
        If the saved project context cannot be validated.
    """
    _records(project)
    executable = next(
        (
            item
            for item in _executables(project)
            if (item.kind, item.component, item.path) == (kind, component, artifact_path)
        ),
        None,
    )
    if executable is None or executable.sha256 is None:
        raise ValueError("select a declared executable with a transferred artifact digest")
    status, reason = _local_status(project, executable)
    if status != "current":
        raise ValueError(f"project ELF is not current: {status}: {reason}")
    root = project.snapshot.get("local_root")
    relative = PurePosixPath(executable.path)
    if (
        not isinstance(root, str)
        or relative.is_absolute()
        or ".." in relative.parts
        or relative.as_posix() != executable.path
        or "\\" in executable.path
    ):
        raise ValueError("invalid project artifact path")
    base = Path(root).resolve(strict=True)
    source = base.joinpath(*relative.parts).resolve(strict=True)
    source.relative_to(base)
    if source.suffix.lower() != ".elf":
        raise ValueError("project firmware import requires a declared ELF")
    image = _workspace(project).import_image(source)
    actual_digest = _elf_digest(image)
    if actual_digest != executable.sha256:
        raise ValueError(
            "project ELF changed during import; image retained but not associated "
            f"(expected {executable.sha256}, imported {actual_digest})"
        )
    status, reason = _local_status(project, executable)
    if status != "current":
        raise ValueError(
            f"project ELF changed during import; image retained but not associated: "
            f"{status}: {reason}"
        )
    return {
        "project": project.name,
        "kind": executable.kind,
        "component": executable.component,
        "artifact_path": executable.path,
        "artifact_sha256": executable.sha256,
        "image_id": image.image_id,
        "analysis": None,
        "link_id": None,
        "limitation": "Imported only; no analysis, association or target identity is asserted.",
    }


def current_project_firmware_link(
    project: SavedProject, link_id: int, *, require_analysis: bool = False
) -> JsonObject:
    """Return one revalidated association, rejecting stale or missing inputs.

    Parameters
    ----------
    project : SavedProject
        Selected named project.
    link_id : int
        Explicit association identifier.
    require_analysis : bool
        Require an unchanged provider result.

    Returns
    -------
    JsonObject
        The exact saved association and its current status.

    Raises
    ------
    ValueError
        If the link or its required analysis cannot be used.
    """
    if type(link_id) is not int or link_id < 1:
        raise ValueError("invalid project firmware link ID")
    links = project_firmware_inventory(project)["links"]
    if not isinstance(links, list):
        raise ValueError("invalid project firmware inventory")
    link = next(
        (item for item in links if isinstance(item, dict) and item.get("id") == link_id),
        None,
    )
    if link is None:
        raise ValueError("unknown project firmware link")
    if link.get("status") != "current":
        raise ValueError(f"project firmware link is not current: {link.get('status')}")
    provider = link.get("provider")
    status = link.get("analysis_status")
    if provider is not None and status != "current":
        raise ValueError(f"project firmware analysis is not current: {status}")
    if require_analysis and (not isinstance(provider, str) or status != "current"):
        raise ValueError("project firmware link has no selected analysis")
    return link


def project_firmware_functions(
    project: SavedProject, link_id: int, offset: int = 0, limit: int = 10
) -> JsonObject:
    """Return a bounded page of functions from the association's exact analysis.

    Parameters
    ----------
    project : SavedProject
        Named project to inspect.
    link_id : int
        Explicit association with a selected analysis.
    offset : int
        Zero-based function index.
    limit : int
        Maximum number of functions, between one and ten.

    Returns
    -------
    JsonObject
        A bounded page with analysis provenance and limitations.

    Raises
    ------
    ValueError
        If the page or association is invalid or changes during inspection.
    """
    if type(offset) is not int or not 0 <= offset <= 1000000:
        raise ValueError("invalid function page offset")
    if type(limit) is not int or not 1 <= limit <= 10:
        raise ValueError("invalid function page limit")
    link = current_project_firmware_link(project, link_id, require_analysis=True)
    image_id, provider = link.get("image_id"), link.get("provider")
    if not isinstance(image_id, str) or not isinstance(provider, str):
        raise ValueError("invalid project firmware link identity")
    image = _workspace(project).get_image(image_id)
    if image is None:
        raise ValueError("project firmware image is unavailable")
    analysis, digest = load_firmware_analysis(image, provider)
    if digest != link.get("analysis_sha256") or analysis.sha256 != link.get("artifact_sha256"):
        raise ValueError("project firmware analysis changed; reload the association")
    items: list[JsonValue] = []
    page: JsonObject = {
        "section": "firmware_functions",
        "project": project.name,
        "link_id": link_id,
        "image_id": image_id,
        "provider": provider,
        "analysis_sha256": digest,
        "offset": offset,
        "limit": limit,
        "total": len(analysis.functions),
        "items": items,
        "has_more": offset < len(analysis.functions),
        "byte_limited": False,
        "limitation": "Static provider functions; target execution and source provenance unverified.",
    }
    if analysis.limitations:
        page["analysis_limitations"] = list(analysis.limitations)
    for function in analysis.functions[offset : offset + limit]:
        items.append(
            {
                "name": function.name,
                "start": function.start,
                "end": function.end,
                "instruction_count": len(function.instructions),
            }
        )
        page["has_more"] = offset + len(items) < len(analysis.functions)
        if len(json.dumps({"result": page, "truncated": False}, ensure_ascii=True)) > 8192:
            items.pop()
            if not items:
                raise ValueError("one function exceeds the 8192-byte result limit")
            page["has_more"] = True
            page["byte_limited"] = True
            break
    if current_project_firmware_link(project, link_id, require_analysis=True) != link:
        raise ValueError("project firmware association changed during inspection")
    return page


def link_project_firmware(
    project: SavedProject,
    kind: str,
    component: str,
    artifact_path: str,
    image_id: str,
    provider: str | None = None,
) -> JsonObject:
    """Persist an explicit matching ELF and optional verified analysis snapshot.

    Parameters
    ----------
    project : SavedProject
        Selected project containing the executable and firmware workspace.
    kind : str
        Declared component kind.
    component : str
        Declared component name.
    artifact_path : str
        Project-relative executable path.
    image_id : str
        Explicitly selected firmware image identifier.
    provider : str or None
        Analysis provider to bind, or None to link the image alone.

    Returns
    -------
    JsonObject
        Immutable link with artifact, image and optional analysis identities.

    Raises
    ------
    ValueError
        If the executable, image, digest or analysis does not match.
    OSError
        If the project or firmware files cannot be read.
    sqlite3.Error
        If the association cannot be recorded.
    """
    executable = next(
        (
            item
            for item in _executables(project)
            if (item.kind, item.component, item.path) == (kind, component, artifact_path)
        ),
        None,
    )
    if executable is None or executable.sha256 is None:
        raise ValueError("select a declared executable with a transferred artifact digest")
    image = _workspace(project).resolve_image(image_id)
    if image is None:
        raise ValueError("unknown firmware image")
    image_id = image.image_id
    if _elf_digest(image) != executable.sha256:
        raise ValueError("firmware ELF digest does not match the project artifact")
    analysis_digest = None if provider is None else load_firmware_analysis(image, provider)[1]
    local_status, local_reason = _local_status(project, executable)
    timestamp = datetime.now(UTC).isoformat(timespec="seconds")
    if project.database.is_symlink():
        raise ValueError("project database must not be a symbolic link")
    with (
        closing(sqlite3.connect(project.database.absolute().as_uri() + "?mode=rw", uri=True)) as db,
        db,
    ):
        db.execute("BEGIN IMMEDIATE")
        _check_project(db, project)
        db.execute(
            f"CREATE TABLE IF NOT EXISTS {_TABLE} ("
            "id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, kind TEXT NOT NULL, "
            "component TEXT NOT NULL, artifact_path TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, "
            "image_id TEXT NOT NULL, provider TEXT, analysis_sha256 TEXT)"
        )
        cursor = db.execute(
            f"INSERT INTO {_TABLE} "
            "(created_at, kind, component, artifact_path, artifact_sha256, image_id, "
            "provider, analysis_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                timestamp,
                kind,
                component,
                artifact_path,
                executable.sha256,
                image_id,
                provider,
                analysis_digest,
            ),
        )
        link_id = cursor.lastrowid
    return {
        "id": link_id,
        "created_at": timestamp,
        "kind": kind,
        "component": component,
        "artifact_path": artifact_path,
        "artifact_sha256": executable.sha256,
        "image_id": image_id,
        "provider": provider,
        "analysis_sha256": analysis_digest,
        "local_status": local_status,
        "local_reason": local_reason,
        "limitation": "Artifact matches do not establish target identity or source build provenance.",
    }
