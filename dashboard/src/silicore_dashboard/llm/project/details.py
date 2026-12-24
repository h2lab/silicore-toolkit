# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Paged, size-bounded disclosure of locally recorded project metadata."""

import hashlib
import json
import sqlite3
from dataclasses import asdict, replace

from silicore_audit import ThreatElementKind
from silicore_dashboard.analysis import AnalysisError
from silicore_dashboard.audit import ProjectContext, _json_object
from silicore_dashboard.llm.contracts import JsonObject, JsonValue, ToolResult
from silicore_dashboard.project_firmware import project_firmware_inventory
from silicore_dashboard.projects import SavedProject, current_threat_model, project_threat_models
from silicore_dashboard.project_threat_view import threat_elements

MAX_PROJECT_DETAILS_BYTES = 8192


def project_details(
    project: ProjectContext | None,
    section: str,
    offset: int,
    limit: int,
    model_id: str | None = None,
    *,
    saved_project: SavedProject | None = None,
) -> JsonObject:
    """Return one bounded page of project metadata for the agent.

    Parameters
    ----------
    project : ProjectContext or None
        Active transferred project, if available.
    section : str
        Project identity, component, artifact, source, firmware-link or threat-model section.
    offset : int
        Zero-based index of the first item.
    limit : int
        Maximum items to return, between 1 and 10.
    model_id : str or None
        Optional model to inspect without changing the project's selection.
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
    threat_sections = ("threat_model", "threat_components", "threat_tasks", "threat_elements")
    if (
        section
        not in (
            "identity",
            "components",
            "artifacts",
            "source_roots",
            "source_metadata",
            "firmware_links",
            "threat_models",
            "threat_model",
            "threat_components",
            "threat_tasks",
            "threat_elements",
        )
        or isinstance(offset, bool)
        or not isinstance(offset, int)
        or not 0 <= offset <= 1000000
        or isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= 10
        or (
            model_id is not None
            and (
                not isinstance(model_id, str)
                or not model_id.strip()
                or section not in threat_sections
            )
        )
    ):
        raise ValueError("invalid project details section or page bounds")
    if section == "threat_models":
        if saved_project is None:
            return {"section": section, "unavailable_reason": "no named project is selected"}
        try:
            models, selected = project_threat_models(saved_project)
        except (OSError, sqlite3.Error) as error:
            raise ValueError(
                f"cannot inspect project threat models ({type(error).__name__})"
            ) from error
        catalogue: list[JsonValue] = [
            {
                "model_id": item.model_id,
                "name": item.name,
                "version": item.version,
                "rtos": item.rtos,
                "compatible": item.rtos == saved_project.snapshot["rtos"],
                "selected": selected is not None and item.model_id == selected.model_id,
            }
            for item in models
        ]
        selection: JsonObject = {
            "selected_model_id": None if selected is None else selected.model_id,
            "selected_model_version": None if selected is None else selected.version,
        }
        revision = hashlib.sha256(
            json.dumps([catalogue, selection], ensure_ascii=True, sort_keys=True).encode()
        ).hexdigest()
        return _page(
            section,
            offset,
            limit,
            len(catalogue),
            catalogue[offset : offset + limit],
            metadata={
                **selection,
                "catalogue_revision": revision,
                "limitation": "Model summaries only; selection can be changed only by the auditor.",
            },
        )
    if section in threat_sections:
        if saved_project is None:
            return {"section": section, "unavailable_reason": "no named project is selected"}
        try:
            if model_id is None:
                model = current_threat_model(saved_project)
                selected = model
            else:
                models, selected = project_threat_models(saved_project)
                model = next((item for item in models if item.model_id == model_id), None)
                if model is None:
                    raise ValueError("unknown threat model")
                if model.rtos != saved_project.snapshot["rtos"]:
                    raise ValueError("threat model RTOS does not match the project")
        except (OSError, sqlite3.Error) as error:
            raise ValueError(
                f"cannot inspect project threat model ({type(error).__name__})"
            ) from error
        if model is None:
            return {
                "section": section,
                "unavailable_reason": "no threat model selected; ask the auditor to select one",
            }
        metadata: JsonObject = {
            "model_id": model.model_id,
            "model_version": model.version,
            "selected": selected is not None and model.model_id == selected.model_id,
            "selected_model_id": None if selected is None else selected.model_id,
            "selected_model_version": None if selected is None else selected.version,
            "limitation": (
                "Project assumptions only; task identity, compromise and target state are "
                "not verified. Classifications do not propagate between related elements. "
                "Selection does not bind an audit dossier."
            ),
        }
        if section == "threat_model":
            threat_items: list[JsonValue] = [
                {
                    "model_id": model.model_id,
                    "version": model.version,
                    "name": model.name,
                    "rtos": model.rtos,
                    "declaration_name": model.declaration_name,
                    "declaration_sha256": model.declaration_sha256,
                    "component_count": len(model.components),
                    "task_count": len(model.tasks),
                    "element_count": len(model.elements),
                }
            ]
        elif section == "threat_components":
            threat_items = [
                _json_object(asdict(item), "threat component") for item in model.components
            ]
        elif section == "threat_tasks":
            threat_items = [_json_object(asdict(item), "threat task") for item in model.tasks]
        else:
            components = {
                item.identifier: item
                for item in model.elements
                if item.kind == ThreatElementKind.COMPONENT
            }
            represented = {(item.subtype, item.name) for item in components.values()}
            task_names = {
                item.name for item in model.elements if item.kind == ThreatElementKind.TASK
            }
            metadata["legacy_component_count"] = sum(
                (item.kind, item.name) not in represented for item in model.components
            )
            metadata["legacy_task_count"] = sum(item.task not in task_names for item in model.tasks)
            threat_items = []
            for item, row in zip(model.elements, threat_elements(saved_project, model)):
                if item.parent is not None:
                    parent = components[item.parent]
                    row["component"] = {
                        "id": f"component:{parent.identifier}",
                        "kind": parent.subtype,
                        "name": parent.name,
                    }
                threat_items.append(_json_object(row, "threat element"))
        return _page(
            section,
            offset,
            limit,
            len(threat_items),
            threat_items[offset : offset + limit],
            metadata=metadata,
        )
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
        if saved_project is None or section in ("source_roots", "source_metadata"):
            return {
                "section": section,
                "unavailable_reason": (
                    "no active transferred project; saved sources are not authorized"
                ),
            }
        return _saved_details(saved_project, section, offset, limit)
    else:
        return _active_details(project, section, offset, limit, saved_project)
    return _page(section, offset, limit, total, items)


def _active_details(
    project: ProjectContext,
    section: str,
    offset: int,
    limit: int,
    saved_project: SavedProject | None,
) -> JsonObject:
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
                "dashboard_project": None if saved_project is None else saved_project.name,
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


def _saved_details(saved: SavedProject, section: str, offset: int, limit: int) -> JsonObject:
    snapshot = saved.snapshot
    if section == "identity":
        items: list[JsonValue] = [
            {
                "dashboard_project": saved.name,
                "rtos": snapshot.get("rtos"),
                "name": snapshot.get("name"),
                "version": snapshot.get("version"),
                "local_root": snapshot.get("local_root"),
                "server_path": snapshot.get("server_path"),
                "loaded_at": snapshot.get("loaded_at"),
            }
        ]
    else:
        value = snapshot.get(section)
        if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
            raise ValueError("invalid saved project metadata")
        items = value
    return _page(
        section,
        offset,
        limit,
        len(items),
        items[offset : offset + limit],
        metadata={
            "limitation": (
                "Historical project metadata; source access is not restored and target identity "
                "is not verified."
            )
        },
    )


def _page(
    section: str,
    offset: int,
    limit: int,
    total: int,
    items: list[JsonValue],
    *,
    metadata: JsonObject | None = None,
) -> JsonObject:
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
    if metadata is not None:
        page.update(metadata)
    if len(json.dumps({"result": page, "truncated": False}, ensure_ascii=True)) > (
        MAX_PROJECT_DETAILS_BYTES
    ):
        raise ValueError("project metadata exceeds the 8192-byte result limit")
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
