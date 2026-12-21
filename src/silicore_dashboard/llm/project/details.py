# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Paged, size-bounded disclosure of locally recorded project metadata."""

import json
import sqlite3
from dataclasses import replace

from silicore_dashboard.analysis import AnalysisError
from silicore_dashboard.audit import ProjectContext, _json_object
from silicore_dashboard.llm.contracts import JsonObject, JsonValue, ToolResult
from silicore_dashboard.project_firmware import project_firmware_inventory
from silicore_dashboard.projects import SavedProject

MAX_PROJECT_DETAILS_BYTES = 8192


def project_details(
    project: ProjectContext | None,
    section: str,
    offset: int,
    limit: int,
    *,
    saved_project: SavedProject | None = None,
) -> JsonObject:
    """Return one bounded page of project metadata for the agent.

    Parameters
    ----------
    project : ProjectContext or None
        Active transferred project, if available.
    section : str
        One of identity, components, artifacts, source_roots, source_metadata or firmware_links.
    offset : int
        Zero-based index of the first item.
    limit : int
        Maximum items to return, between 1 and 10.
    saved_project : SavedProject or None
        Named project snapshot; its source authorization is not restored.

    Returns
    -------
    JsonObject
        A page with its total count, continuation and byte-limit status, or an explicit
        unavailability reason when workspace metadata is not present.

    Raises
    ------
    ValueError
        If the section or page bounds are invalid, or one item cannot fit.
    """
    if (
        section
        not in (
            "identity",
            "components",
            "artifacts",
            "source_roots",
            "source_metadata",
            "firmware_links",
        )
        or isinstance(offset, bool)
        or not isinstance(offset, int)
        or not 0 <= offset <= 1000000
        or isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= 10
    ):
        raise ValueError("invalid project details section or page bounds")
    if section == "firmware_links":
        if saved_project is None:
            return {"section": section, "unavailable_reason": "no named project is selected"}
        try:
            inventory = project_firmware_inventory(saved_project)
        except (AnalysisError, OSError, sqlite3.Error) as error:
            raise ValueError(f"cannot inspect project firmware links: {error}") from error
        links = inventory["links"]
        if not isinstance(links, list):
            raise ValueError("invalid project firmware inventory")
        total = len(links)
        items = links[offset : offset + limit]
    elif project is None:
        return {
            "section": section,
            "unavailable_reason": "no active transferred project; saved sources are not authorized",
        }
    else:
        return _active_details(project, section, offset, limit)
    return _page(section, offset, limit, total, items)


def _active_details(project: ProjectContext, section: str, offset: int, limit: int) -> JsonObject:
    workspace = project.source_workspace
    if section in ("source_roots", "source_metadata") and workspace is None:
        return {
            "section": section,
            "unavailable_reason": "no authorized source workspace is recorded for this project",
        }
    items: list[JsonValue]
    if section == "identity":
        items = [
            {
                "rtos": project.rtos,
                "name": project.description.name,
                "version": project.description.version,
                "local_root": project.local_root,
                "server_path": project.server_path,
                "loaded_at": project.loaded_at,
                "source_workspace": None if workspace is None else str(workspace.path),
            }
        ]
        total = 1
        items = items[offset : offset + limit]
    elif section == "components":
        total = len(project.description.components)
        items = [
            _json_object(component.to_dict(), "project component")
            for component in project.description.components[offset : offset + limit]
        ]
    elif section == "artifacts":
        total = len(project.artifacts)
        items = [
            {"path": artifact.path, "size": artifact.size, "sha256": artifact.sha256}
            for artifact in project.artifacts[offset : offset + limit]
        ]
    elif workspace is not None and section == "source_roots":
        total = len(workspace.roots)
        items = [
            {"alias": root.alias, "directory": root.directory}
            for root in workspace.roots[offset : offset + limit]
        ]
    elif workspace is not None:
        total = len(workspace.metadata)
        items = [
            {"name": name, "sha256": digest}
            for name, digest in workspace.metadata[offset : offset + limit]
        ]
    else:
        raise ValueError("workspace metadata is unavailable")
    return _page(section, offset, limit, total, items)


def _page(section: str, offset: int, limit: int, total: int, items: list[JsonValue]) -> JsonObject:
    selected: list[JsonValue] = []
    page: JsonObject = {
        "section": section,
        "offset": offset,
        "limit": limit,
        "total": total,
        "items": selected,
        "has_more": offset < total,
        "byte_limited": False,
    }
    if section == "firmware_links":
        page["limitation"] = (
            "Historical associations do not verify target identity or source build provenance."
        )
    for item in items:
        selected.append(item)
        page["has_more"] = offset + len(selected) < total
        if (
            len(json.dumps({"result": page, "truncated": False}, ensure_ascii=True))
            > MAX_PROJECT_DETAILS_BYTES
        ):
            selected.pop()
            if not selected:
                raise ValueError("one project metadata item exceeds the 8192-byte result limit")
            page["has_more"] = True
            page["byte_limited"] = True
            break
    return page


def bound_disclosed_details(result: ToolResult) -> ToolResult:
    """Keep the disclosed page bounded even if masking expands its contents.

    Parameters
    ----------
    result : ToolResult
        Already-masked project metadata result.

    Returns
    -------
    ToolResult
        The unchanged result, a shorter page, or an explicit error if no item fits.
    """
    if len(result.content.encode("utf-8")) <= MAX_PROJECT_DETAILS_BYTES:
        return result
    try:
        envelope = json.loads(result.content)
    except ValueError:
        envelope = None
    if isinstance(envelope, dict) and isinstance(envelope.get("result"), dict):
        page = envelope["result"]
        items = page.get("items")
        if isinstance(items, list):
            while items:
                items.pop()
                page["has_more"] = True
                page["byte_limited"] = True
                content = json.dumps(envelope, ensure_ascii=True)
                if items and len(content) <= MAX_PROJECT_DETAILS_BYTES:
                    return replace(result, content=content)
    return ToolResult(
        result.call_id,
        json.dumps(
            {
                "error": "project metadata exceeds the result limit after masking; inspect local audit"
            }
        ),
        is_error=True,
    )
