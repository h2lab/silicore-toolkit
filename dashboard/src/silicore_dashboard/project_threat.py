# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Project-local, RTOS-neutral threat configuration commands."""

from contextlib import closing
from dataclasses import asdict, replace
import json
from pathlib import PurePosixPath
import sqlite3

from silicore_audit import (
    ComponentAssumption,
    Controllability,
    Fallibility,
    TaskAssignment,
    ThreatElement,
    ThreatElementKind,
    ThreatModel,
    Trust,
    store,
)

from .projects import SavedProject, _THREAT_SELECTION, _validate_project_identity

HELP = """project threat create ID NAME [--select]
project threat list | select ID | show | inventory | upgrade
project threat set KIND:ID [--trust VALUE] [--control VALUE] [--fallible VALUE]
project threat add task NAME | add input|component NAME --kind TYPE
project threat bind task:ID component:ID | unbind task:ID | remove KIND:ID
project threat duplicate ID NAME | diff REVISION REVISION
project threat history | history show REVISION | history restore REVISION
Append --expect REVISION to a change to reject a stale model."""


def _selection(db: sqlite3.Connection) -> str | None:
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


def _select(db: sqlite3.Connection, model: ThreatModel) -> None:
    db.execute(
        f"CREATE TABLE IF NOT EXISTS {_THREAT_SELECTION} "
        "(singleton INTEGER PRIMARY KEY CHECK (singleton = 1), model_id TEXT NOT NULL)"
    )
    _selection(db)
    db.execute(
        f"INSERT INTO {_THREAT_SELECTION} VALUES (1, ?) "
        "ON CONFLICT(singleton) DO UPDATE SET model_id = excluded.model_id",
        (model.model_id,),
    )


def _latest(models: tuple[ThreatModel, ...], model_id: str, rtos: str) -> ThreatModel:
    matches = [model for model in models if model.model_id == model_id]
    if not matches:
        raise ValueError("unknown threat model")
    if any(model.rtos != rtos for model in matches):
        raise ValueError("threat model RTOS does not match the project")
    return max(matches, key=lambda model: model.version)


def _revision(models: tuple[ThreatModel, ...], current: ThreatModel, number: str) -> ThreatModel:
    if not number.isascii() or not number.isdecimal() or int(number) < 1:
        raise ValueError("revision must be a positive integer")
    found = next(
        (
            item
            for item in models
            if item.model_id == current.model_id and item.version == int(number)
        ),
        None,
    )
    if found is None:
        raise ValueError("unknown threat model revision")
    return found


def _project_components(saved: SavedProject) -> tuple[tuple[str, str, tuple[str, ...]], ...]:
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


def _project_artifacts(saved: SavedProject) -> dict[str, str]:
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


def _identity(element: ThreatElement) -> tuple[object, ...]:
    return (
        element.kind,
        element.name,
        element.subtype,
        element.origin,
        element.path,
        element.sha256,
        element.parent if element.kind == ThreatElementKind.ELF else None,
    )


class _Identifiers:
    def __init__(self, models: tuple[ThreatModel, ...]) -> None:
        elements = [element for model in models for element in model.elements]
        self._next = max((element.identifier for element in elements), default=0) + 1
        self._known = {_identity(element): element.identifier for element in elements}

    def assign(self, element: ThreatElement, *, reuse: bool) -> ThreatElement:
        identity = _identity(element)
        number = self._known.get(identity) if reuse else None
        if number is None:
            number = self._next
            self._next += 1
            self._known[identity] = number
        return replace(element, identifier=number)


def _element(
    kind: ThreatElementKind,
    name: str,
    subtype: str,
    origin: str,
    *,
    parent: int | None = None,
    path: str | None = None,
    digest: str | None = None,
) -> ThreatElement:
    component = kind == ThreatElementKind.COMPONENT
    return ThreatElement(
        1,
        kind,
        name,
        subtype,
        origin,
        None if component else Trust.UNKNOWN,
        None if component else Controllability.UNKNOWN,
        parent=parent,
        path=path,
        sha256=digest,
    )


def _upgrade(
    saved: SavedProject, model: ThreatModel, models: tuple[ThreatModel, ...]
) -> ThreatModel:
    """Add identifiers to legacy assumptions and import declared project artifacts."""
    identifiers = _Identifiers(models)
    elements = list(model.elements)
    declared = _project_components(saved)
    components = list(model.components)
    identities = {(item.kind, item.name) for item in components}
    for kind, name, _ in declared:
        if (kind, name) not in identities:
            components.append(
                ComponentAssumption(name, kind, Trust.UNKNOWN, Controllability.UNKNOWN)
            )
            identities.add((kind, name))
    by_component = {
        (item.subtype, item.name): item
        for item in elements
        if item.kind == ThreatElementKind.COMPONENT
    }
    for component in components:
        key = (component.kind, component.name)
        if key not in by_component:
            item = identifiers.assign(
                _element(ThreatElementKind.COMPONENT, component.name, component.kind, "project"),
                reuse=True,
            )
            elements.append(item)
            by_component[key] = item
    artifacts = _project_artifacts(saved)
    existing = {_identity(item) for item in elements}
    for kind, name, paths in declared:
        owner = by_component.get((kind, name))
        if owner is None:
            continue
        for path in paths:
            if PurePosixPath(path).suffix.lower() != ".elf":
                continue
            item = _element(
                ThreatElementKind.ELF,
                PurePosixPath(path).name,
                "elf",
                "project",
                parent=owner.identifier,
                path=path,
                digest=artifacts.get(path),
            )
            if _identity(item) not in existing:
                item = identifiers.assign(item, reuse=True)
                elements.append(item)
                existing.add(_identity(item))
    for assignment in model.tasks:
        if any(
            item.kind == ThreatElementKind.TASK and item.name == assignment.task
            for item in elements
        ):
            continue
        owner = by_component.get(("application", assignment.application))
        item = identifiers.assign(
            _element(
                ThreatElementKind.TASK,
                assignment.task,
                "task",
                "auditor",
                parent=None if owner is None else owner.identifier,
            ),
            reuse=False,
        )
        elements.append(item)
    return replace(model, components=tuple(components), elements=tuple(elements))


def _reference(model: ThreatModel, value: str) -> ThreatElement:
    kind, separator, number = value.partition(":")
    if not separator or not number.isascii() or not number.isdecimal():
        raise ValueError("expected an element identifier such as component:1")
    found = next(
        (item for item in model.elements if item.kind == kind and item.identifier == int(number)),
        None,
    )
    if found is None:
        raise ValueError(f"unknown threat element: {value}")
    return found


def _display(saved: SavedProject, model: ThreatModel) -> dict[str, object]:
    components = {(item.kind, item.name): item for item in model.components}
    declared = {(kind, name): paths for kind, name, paths in _project_components(saved)}
    artifacts = _project_artifacts(saved)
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
    represented = {
        (item.subtype, item.name)
        for item in model.elements
        if item.kind == ThreatElementKind.COMPONENT
    }
    legacy = [
        asdict(item) for item in model.components if (item.kind, item.name) not in represented
    ]
    task_names = {item.name for item in model.elements if item.kind == ThreatElementKind.TASK}
    legacy_tasks = [asdict(item) for item in model.tasks if item.task not in task_names]
    return {
        "project": saved.name,
        "model_id": model.model_id,
        "name": model.name,
        "version": model.version,
        "rtos": model.rtos,
        "elements": elements,
        "legacy_components": legacy,
        "legacy_tasks": legacy_tasks,
        "limitation": (
            "Auditor assumptions and historical project metadata only; target state and "
            "artifact files are not verified. Use upgrade to add IDs to legacy assumptions."
        ),
    }


def _inventory(saved: SavedProject, model: ThreatModel) -> dict[str, object]:
    result = _display(saved, model)
    declared = _project_components(saved)
    artifacts = _project_artifacts(saved)
    components = {
        (item.subtype, item.name): item
        for item in model.elements
        if item.kind == ThreatElementKind.COMPONENT
    }
    configured_elves = {
        (item.parent, item.path, item.sha256)
        for item in model.elements
        if item.kind == ThreatElementKind.ELF
    }
    missing: list[dict[str, object]] = []
    for kind, name, paths in declared:
        component = components.get((kind, name))
        if component is None:
            missing.append({"kind": "component", "subtype": kind, "name": name})
        for path in paths:
            if PurePosixPath(path).suffix.lower() != ".elf":
                continue
            owner = None if component is None else component.identifier
            if (owner, path, artifacts.get(path)) not in configured_elves:
                missing.append(
                    {
                        "kind": "elf",
                        "component": {"kind": kind, "name": name},
                        "path": path,
                        "sha256": artifacts.get(path),
                    }
                )
    result["unconfigured_project_elements"] = missing
    return result


def _set(model: ThreatModel, args: list[str]) -> ThreatModel:
    if len(args) < 3 or len(args) % 2 != 1:
        raise ValueError(
            "Usage: project threat set KIND:ID [--trust VALUE] [--control VALUE] [--fallible VALUE]"
        )
    item = _reference(model, args[0])
    values: dict[str, str] = {}
    for option, value in zip(args[1::2], args[2::2]):
        if option not in ("--trust", "--control", "--fallible") or option in values:
            raise ValueError("invalid or duplicate threat attribute")
        values[option] = value
    trust = Trust(values["--trust"]) if "--trust" in values else None
    control = Controllability(values["--control"]) if "--control" in values else None
    fallibility = Fallibility(values["--fallible"]) if "--fallible" in values else item.fallibility
    components = model.components
    if item.kind == ThreatElementKind.COMPONENT:
        components = tuple(
            (
                replace(
                    component,
                    trust=component.trust if trust is None else trust,
                    controllability=component.controllability if control is None else control,
                )
                if (component.kind, component.name) == (item.subtype, item.name)
                else component
            )
            for component in components
        )
        changed = replace(item, fallibility=fallibility)
    else:
        changed = replace(
            item,
            trust=item.trust if trust is None else trust,
            controllability=item.controllability if control is None else control,
            fallibility=fallibility,
        )
    return replace(
        model,
        components=components,
        elements=tuple(
            changed if entry.identifier == item.identifier else entry for entry in model.elements
        ),
    )


def _bind(model: ThreatModel, task_ref: str, component_ref: str | None) -> ThreatModel:
    task = _reference(model, task_ref)
    if task.kind != ThreatElementKind.TASK:
        raise ValueError("binding requires a task")
    component = None if component_ref is None else _reference(model, component_ref)
    if component is not None and component.kind != ThreatElementKind.COMPONENT:
        raise ValueError("binding requires a component")
    tasks = tuple(item for item in model.tasks if item.task != task.name)
    if component is not None and component.subtype == "application":
        tasks += (TaskAssignment(task.name, component.name),)
    changed = replace(task, parent=None if component is None else component.identifier)
    return replace(
        model,
        tasks=tasks,
        elements=tuple(
            changed if item.identifier == task.identifier else item for item in model.elements
        ),
    )


def _change(
    saved: SavedProject, model: ThreatModel, models: tuple[ThreatModel, ...], args: list[str]
) -> ThreatModel:
    match args:
        case ["upgrade"]:
            return _upgrade(saved, model, models)
        case ["set", *params]:
            return _set(model, params)
        case ["add", "component", name, "--kind", subtype]:
            if any((item.kind, item.name) == (subtype, name) for item in model.components):
                raise ValueError("component already exists")
            item = _Identifiers(models).assign(
                _element(ThreatElementKind.COMPONENT, name, subtype, "auditor"), reuse=False
            )
            component = ComponentAssumption(name, subtype, Trust.UNKNOWN, Controllability.UNKNOWN)
            return replace(
                model,
                components=(*model.components, component),
                elements=(*model.elements, item),
            )
        case ["add", "task", name] | ["add", "input", name, "--kind", _]:
            kind = ThreatElementKind.TASK if args[1] == "task" else ThreatElementKind.INPUT
            subtype = "task" if kind == ThreatElementKind.TASK else args[4]
            if any(item.kind == kind and item.name == name for item in model.elements):
                raise ValueError("threat element already exists")
            if kind == ThreatElementKind.TASK and any(item.task == name for item in model.tasks):
                raise ValueError("task already exists in legacy assumptions; use upgrade")
            item = _Identifiers(models).assign(
                _element(kind, name, subtype, "auditor"), reuse=False
            )
            return replace(model, elements=(*model.elements, item))
        case ["bind", task, component]:
            return _bind(model, task, component)
        case ["unbind", task]:
            return _bind(model, task, None)
        case ["remove", reference]:
            item = _reference(model, reference)
            if item.kind == ThreatElementKind.COMPONENT:
                if item.origin != "auditor":
                    raise ValueError("declared project components cannot be removed")
                if any(entry.parent == item.identifier for entry in model.elements) or any(
                    item.subtype == "application" and task.application == item.name
                    for task in model.tasks
                ):
                    raise ValueError("unbind component dependents before removal")
                return replace(
                    model,
                    components=tuple(
                        component
                        for component in model.components
                        if (component.kind, component.name) != (item.subtype, item.name)
                    ),
                    elements=tuple(
                        entry for entry in model.elements if entry.identifier != item.identifier
                    ),
                )
            tasks = (
                tuple(task for task in model.tasks if task.task != item.name)
                if item.kind == ThreatElementKind.TASK
                else model.tasks
            )
            return replace(
                model,
                tasks=tasks,
                elements=tuple(
                    entry for entry in model.elements if entry.identifier != item.identifier
                ),
            )
        case _:
            raise ValueError(HELP)


def project_threat_command(saved: SavedProject, args: list[str]) -> str:
    """Run a threat command against the selected named project's journal.

    Parameters
    ----------
    saved : SavedProject
        Selected project and its validated historical snapshot.
    args : list[str]
        Arguments following ``project threat``.

    Returns
    -------
    str
        JSON result for display.

    Raises
    ------
    ValueError
        If the command, project, model or requested revision is invalid.
    """
    args = list(args)
    expected: int | None = None
    if "--expect" in args:
        if (
            len(args) < 3
            or args[-2] != "--expect"
            or args.count("--expect") != 1
            or not args[-1].isascii()
            or not args[-1].isdecimal()
            or int(args[-1]) < 1
        ):
            raise ValueError("--expect requires a positive revision at the end of the command")
        expected = int(args[-1])
        args = args[:-2]
    writes = bool(args) and args[0] in {
        "create",
        "select",
        "upgrade",
        "set",
        "add",
        "bind",
        "unbind",
        "remove",
        "duplicate",
    }
    writes = writes or args[:2] == ["history", "restore"]
    if expected is not None and (not writes or args[0] in ("create", "select")):
        raise ValueError("--expect applies only to changes to the selected model")
    with closing(sqlite3.connect(saved.database.absolute().as_uri() + "?mode=rw", uri=True)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE" if writes else "BEGIN")
            _validate_project_identity(db, saved)
            models = store.read_threat_models(db)
            rtos = saved.snapshot.get("rtos")
            if not isinstance(rtos, str) or not rtos:
                raise ValueError("invalid project RTOS")
            selected = _selection(db)
            if args == ["list"]:
                latest: dict[str, ThreatModel] = {}
                for item in models:
                    if item.rtos == rtos:
                        latest[item.model_id] = item
                result: object = [
                    {
                        "id": item.model_id,
                        "name": item.name,
                        "version": item.version,
                        "selected": item.model_id == selected,
                    }
                    for item in latest.values()
                ]
            elif len(args) in (3, 4) and args[0] == "create":
                if len(args) == 4 and args[3] != "--select":
                    raise ValueError(HELP)
                if any(item.model_id == args[1] for item in models):
                    raise ValueError("threat model already exists")
                components = tuple(
                    ComponentAssumption(name, kind, Trust.UNKNOWN, Controllability.UNKNOWN)
                    for kind, name, _ in _project_components(saved)
                )
                model = _upgrade(saved, ThreatModel(args[1], 1, args[2], rtos, components), models)
                store.append_threat_model(db, model, 0)
                if len(args) == 4:
                    _select(db, model)
                result = _display(saved, model)
            elif len(args) == 2 and args[0] == "select":
                model = _latest(models, args[1], rtos)
                _select(db, model)
                result = _display(saved, model)
            else:
                if selected is None:
                    raise ValueError(
                        "no threat model selected; use project threat create ID NAME --select"
                    )
                model = _latest(models, selected, rtos)
                if expected is not None and model.version != expected:
                    raise ValueError("threat model changed; reload before continuing")
                if args == ["show"]:
                    result = _display(saved, model)
                elif args == ["inventory"]:
                    result = _inventory(saved, model)
                elif args == ["history"]:
                    result = [
                        {
                            "version": item.version,
                            "name": item.name,
                            "current": item.version == model.version,
                        }
                        for item in models
                        if item.model_id == model.model_id
                    ]
                elif len(args) == 3 and args[:2] == ["history", "show"]:
                    result = _display(saved, _revision(models, model, args[2]))
                elif len(args) == 3 and args[:2] == ["history", "restore"]:
                    previous = _revision(models, model, args[2])
                    updated = replace(previous, version=model.version + 1)
                    store.append_threat_model(db, updated, model.version)
                    result = _display(saved, updated)
                elif len(args) == 3 and args[0] == "diff":
                    before = asdict(_revision(models, model, args[1]))
                    after = asdict(_revision(models, model, args[2]))
                    result = {
                        key: {"before": before[key], "after": after[key]}
                        for key in before
                        if key != "version" and before[key] != after[key]
                    }
                elif len(args) == 3 and args[0] == "duplicate":
                    updated = replace(model, model_id=args[1], name=args[2], version=1)
                    store.append_threat_model(db, updated, 0)
                    result = _display(saved, updated)
                else:
                    updated = _change(saved, model, models, args)
                    if updated == model:
                        raise ValueError("threat model is unchanged")
                    updated = replace(updated, version=model.version + 1)
                    store.append_threat_model(db, updated, model.version)
                    result = _display(saved, updated)
            return json.dumps(result, indent=2)
