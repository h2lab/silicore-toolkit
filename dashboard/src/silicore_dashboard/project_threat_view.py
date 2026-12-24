# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Read-only projection of threat assumptions against saved project metadata."""

from dataclasses import asdict

from silicore_audit import ThreatElementKind, ThreatModel

from .projects import SavedProject


def project_components(saved: SavedProject) -> tuple[tuple[str, str, tuple[str, ...]], ...]:
    """Validate and return the saved component and executable declarations."""
    raw = saved.snapshot.get("components")
    if not isinstance(raw, list):
        raise ValueError("invalid saved project components")
    components: list[tuple[str, str, tuple[str, ...]]] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("invalid saved project component")
        kind, name, executables = item.get("kind"), item.get("name"), item.get("executables")
        if (
            not isinstance(kind, str)
            or not kind.strip()
            or not isinstance(name, str)
            or not name.strip()
            or not isinstance(executables, list)
        ):
            raise ValueError("invalid saved project component")
        paths: list[str] = []
        for path in executables:
            if not isinstance(path, str) or not path:
                raise ValueError("invalid saved project component executable")
            paths.append(path)
        components.append((kind, name, tuple(paths)))
    identities = [(kind, name) for kind, name, _ in components]
    if len(identities) != len(set(identities)):
        raise ValueError("duplicate saved project component")
    return tuple(components)


def project_artifacts(saved: SavedProject) -> dict[str, str]:
    """Validate and return the saved artifact paths and digests."""
    raw = saved.snapshot.get("artifacts")
    if not isinstance(raw, list):
        raise ValueError("invalid saved project artifacts")
    artifacts: dict[str, str] = {}
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("invalid saved project artifact")
        path, digest = item.get("path"), item.get("sha256")
        if not isinstance(path, str) or not isinstance(digest, str) or path in artifacts:
            raise ValueError("invalid or duplicate saved project artifact")
        artifacts[path] = digest
    return artifacts


def threat_elements(saved: SavedProject, model: ThreatModel) -> list[dict[str, object]]:
    """Describe model elements against the historical project snapshot.

    Parameters
    ----------
    saved : SavedProject
        Validated saved project snapshot.
    model : ThreatModel
        One validated model revision.

    Returns
    -------
    list[dict[str, object]]
        Assumptions with project declaration status, without inspecting files or target state.

    Raises
    ------
    ValueError
        If the saved project metadata is invalid.
    """
    components = {(item.kind, item.name): item for item in model.components}
    declared = {(kind, name): paths for kind, name, paths in project_components(saved)}
    artifacts = project_artifacts(saved)
    by_id = {item.identifier: item for item in model.elements}
    elements: list[dict[str, object]] = []
    for item in model.elements:
        row = asdict(item)
        row["id"] = f"{item.kind}:{item.identifier}"
        if item.kind == ThreatElementKind.COMPONENT:
            component = components[(item.subtype, item.name)]
            row["trust"] = component.trust
            row["controllability"] = component.controllability
            if item.origin == "auditor":
                row["project_status"] = "auditor_declared"
            else:
                row["project_status"] = (
                    "declared" if (item.subtype, item.name) in declared else "not_declared"
                )
        elif item.kind == ThreatElementKind.ELF:
            parent = by_id.get(item.parent) if item.parent is not None else None
            paths = () if parent is None else declared.get((parent.subtype, parent.name), ())
            if item.path not in paths:
                row["project_status"] = "not_declared"
            elif item.sha256 is None or item.path not in artifacts:
                row["project_status"] = "digest_unavailable"
            elif item.sha256 != artifacts[item.path]:
                row["project_status"] = "changed"
            else:
                row["project_status"] = "declared"
        if item.parent is not None:
            row["parent"] = f"component:{item.parent}"
        elements.append(row)
    return elements
