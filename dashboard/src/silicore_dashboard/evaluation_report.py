# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Freeze project and audit metadata and render a private evaluation report."""

from contextlib import closing
from dataclasses import asdict
from datetime import UTC, datetime
import hashlib
from importlib import import_module, resources
import json
import os
from pathlib import Path
import re
import sqlite3
from typing import Protocol
from uuid import uuid4
from xml.sax.saxutils import escape

from silicore_audit import store as product_store

from .llm.contracts import JsonObject, JsonValue
from .llm.project.details import _page
from .projects import SavedProject, _validate_project_identity

_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}\Z")
_SNAPSHOTS = """CREATE TABLE IF NOT EXISTS dashboard_report_snapshots_v1 (
    id TEXT PRIMARY KEY, created_at TEXT NOT NULL, payload TEXT NOT NULL, sha256 TEXT NOT NULL
)"""
_REPORTS = """CREATE TABLE IF NOT EXISTS dashboard_reports_v1 (
    version TEXT PRIMARY KEY, snapshot_id TEXT NOT NULL, created_at TEXT NOT NULL,
    pdf_sha256 TEXT NOT NULL, relative_path TEXT NOT NULL, narrative TEXT NOT NULL
)"""


class _Canvas(Protocol):
    def saveState(self) -> None: ...

    def restoreState(self) -> None: ...

    def setFont(self, name: str, size: int) -> None: ...

    def drawString(self, x: int, y: int, text: str) -> None: ...

    def drawRightString(self, x: int, y: int, text: str) -> None: ...


class _Document(Protocol):
    page: int


def _encoded(value: object) -> str:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )


def _audit_event(
    db: sqlite3.Connection, audit_id: str, writer: str, kind: str, payload: JsonObject
) -> None:
    result = db.execute(
        "INSERT INTO audit_events "
        "SELECT a.id, COALESCE((SELECT MAX(e.sequence) FROM audit_events e "
        "WHERE e.audit_id = a.id), 0) + 1, ?, ?, ?, NULL "
        "FROM audits a WHERE a.id = ? AND a.writer = ? AND a.stopped_at IS NULL",
        (datetime.now(UTC).isoformat(), kind, _encoded(payload), audit_id, writer),
    )
    if result.rowcount != 1:
        raise ValueError("audit is no longer attached to this client")


def _capture(db: sqlite3.Connection, saved: SavedProject, audit_id: str) -> JsonObject:
    _validate_project_identity(db, saved)
    product = product_store._read(db)
    row = db.execute(
        "SELECT id, title, started_at, stopped_at FROM audits WHERE id = ?", (audit_id,)
    ).fetchone()
    if row is None:
        raise ValueError("the selected audit dossier does not exist")
    digest = hashlib.sha256()
    sequence = 0
    events: list[JsonValue] = []
    for event in db.execute(
        "SELECT sequence, created_at, kind, payload FROM audit_events "
        "WHERE audit_id = ? ORDER BY sequence",
        (audit_id,),
    ):
        sequence = event[0]
        digest.update((_encoded(event) + "\n").encode("utf-8"))
        events.append(
            {
                "sequence": event[0],
                "created_at": event[1],
                "kind": event[2],
                "payload": json.loads(event[3]),
            }
        )
    selected = None
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
        "AND name = 'dashboard_threat_selection_v1'"
    ).fetchone():
        selection = db.execute(
            "SELECT singleton, model_id FROM dashboard_threat_selection_v1"
        ).fetchall()
        if selection:
            if len(selection) != 1 or selection[0][0] != 1:
                raise ValueError("invalid threat model selection")
            models = [
                m for m in product_store.read_threat_models(db) if m.model_id == selection[0][1]
            ]
            if not models:
                raise ValueError("selected threat model is missing")
            model = max(models, key=lambda item: item.version)
            if model.rtos != saved.snapshot["rtos"]:
                raise ValueError("selected threat model does not match the project")
            selected = json.loads(_encoded(asdict(model)))
    return {
        "schema_version": 1,
        "project": saved.snapshot,
        "named_project": saved.name,
        "product": {
            "name": product.name,
            "version": product.version,
            "revision": len(product.records),
            "sha256": hashlib.sha256(_encoded(asdict(product)).encode("utf-8")).hexdigest(),
            "records": json.loads(_encoded(asdict(product)["records"])),
        },
        "audit": {
            "id": row[0],
            "title": row[1],
            "started_at": row[2],
            "stopped_at": row[3],
            "last_sequence": sequence,
            "events_sha256": digest.hexdigest(),
            "events": events,
        },
        "selected_threat_model": selected,
    }


def prepare(saved: SavedProject, audit_id: str, writer: str) -> JsonObject:
    """Persist a consistent snapshot of the selected project and audit dossier."""
    snapshot_id = uuid4().hex
    created_at = datetime.now(UTC).isoformat()
    with closing(sqlite3.connect(saved.database.absolute().as_uri() + "?mode=rw", uri=True)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            snapshot = _capture(db, saved, audit_id)
            db.execute(_SNAPSHOTS)
            payload = _encoded(snapshot)
            snapshot_sha256 = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            db.execute(
                "INSERT INTO dashboard_report_snapshots_v1 VALUES (?, ?, ?, ?)",
                (snapshot_id, created_at, payload, snapshot_sha256),
            )
            _audit_event(
                db,
                audit_id,
                writer,
                "report_snapshot",
                {"snapshot_id": snapshot_id, "snapshot_sha256": snapshot_sha256},
            )
    product = snapshot["product"]
    audit = snapshot["audit"]
    assert isinstance(product, dict) and isinstance(audit, dict)
    return {
        "snapshot_id": snapshot_id,
        "snapshot_sha256": snapshot_sha256,
        "created_at": created_at,
        "named_project": saved.name,
        "declared_name": saved.snapshot.get("name"),
        "declared_version": saved.snapshot.get("version"),
        "product_version": product["version"],
        "product_revision": product["revision"],
        "audit_id": audit_id,
        "audit_last_sequence": audit["last_sequence"],
        "limitations": [
            "Historical project declarations do not establish the running target identity.",
            "Authors, approvals, security target and applicable documents are not recorded here.",
            "Findings and conclusions are not drafted by this report generator.",
        ],
    }


def _target(snapshot: JsonObject) -> JsonObject:
    audit = snapshot.get("audit")
    events = audit.get("events") if isinstance(audit, dict) else None
    if not isinstance(events, list):
        raise ValueError("invalid audit events in report snapshot")
    for event in reversed(events):
        if not isinstance(event, dict) or event.get("kind") != "snapshot":
            continue
        payload = event.get("payload")
        data = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(payload, dict) or not isinstance(data, dict):
            raise ValueError("invalid audit target snapshot")
        result: JsonObject = {
            "sequence": event.get("sequence"),
            "captured_at": data.get("captured_at"),
            "stage": payload.get("stage"),
        }
        for name in ("execution", "cores", "svd", "server", "target_identity"):
            observation = data.get(name)
            if not isinstance(observation, dict):
                result[name] = {"unavailable_reason": "not recorded"}
                continue
            observed = observation.get("data")
            source = observation.get("source")
            if not isinstance(observed, dict):
                result[name] = {
                    "source": source,
                    "unavailable_reason": observation.get("unavailable_reason") or "not recorded",
                }
            elif name == "execution":
                result[name] = {
                    "source": source,
                    "state": observed.get("state"),
                    "core": observed.get("core"),
                    "access_port": observed.get("access_port"),
                }
            elif name == "cores":
                cores = observed.get("cores")
                result[name] = {
                    "source": source,
                    "cores": (
                        [
                            {
                                key: core.get(key)
                                for key in ("id", "name", "identity_source", "scope")
                            }
                            for core in cores
                            if isinstance(core, dict)
                        ]
                        if isinstance(cores, list)
                        else []
                    ),
                }
            elif name == "svd":
                result[name] = {"source": source, "device": observed.get("device")}
            elif name == "target_identity":
                result[name] = {
                    "source": source,
                    "sequence": event.get("sequence"),
                    "recorded_at": data.get("captured_at"),
                    **{
                        key: observed.get(key)
                        for key in (
                            "mcu",
                            "core",
                            "core_model",
                            "cpuid",
                            "svd_file",
                            "svd_file_sha256",
                        )
                    },
                }
            else:
                ocd = observed.get("ocd")
                result[name] = {
                    "source": source,
                    "debug_server": ocd.get("executable") if isinstance(ocd, dict) else None,
                }
        for later in reversed(events):
            if not isinstance(later, dict) or later.get("kind") != "llm_context":
                continue
            later_sequence = later.get("sequence")
            snapshot_sequence = event.get("sequence")
            if (
                not isinstance(later_sequence, int)
                or not isinstance(snapshot_sequence, int)
                or later_sequence <= snapshot_sequence
            ):
                continue
            context_payload = later.get("payload")
            context_data = (
                context_payload.get("data") if isinstance(context_payload, dict) else None
            )
            if not isinstance(context_data, dict):
                raise ValueError("invalid historical target context")
            result["target_identity"] = {
                "source": "recorded LLM target context",
                "sequence": later_sequence,
                "recorded_at": later.get("created_at"),
                **{
                    key: context_data.get(key)
                    for key in ("mcu", "core", "core_model", "cpuid", "svd_file", "svd_file_sha256")
                },
            }
            break
        return result
    return {"unavailable_reason": "no audit target snapshot recorded"}


def _target_fact(identity: JsonValue, name: str) -> str:
    if not isinstance(identity, dict):
        return "Not recorded"
    fact = identity.get(name)
    if not isinstance(fact, dict):
        return str(identity.get("unavailable_reason") or "Not recorded")
    source = fact.get("source") or "unknown source"
    value = fact.get("value")
    if value is None:
        return f"Unavailable: {fact.get('unavailable_reason') or 'not recorded'} ({source})"
    return f"{value} ({source})"


def _snapshot_page(
    snapshot: JsonObject,
    section: str,
    offset: int,
    limit: int,
    metadata: JsonObject,
    report: JsonObject | None = None,
) -> JsonObject:
    if type(offset) is not int or not 0 <= offset <= 1000000:
        raise ValueError("invalid report context offset")
    if type(limit) is not int or not 1 <= limit <= 10:
        raise ValueError("invalid report context limit")
    project = snapshot["project"]
    product = snapshot["product"]
    audit = snapshot["audit"]
    if (
        not isinstance(project, dict)
        or not isinstance(product, dict)
        or not isinstance(audit, dict)
    ):
        raise ValueError("invalid report snapshot contents")
    items: JsonValue
    if section == "identity":
        items = [
            {
                "project": {
                    key: project.get(key) for key in ("name", "version", "rtos", "loaded_at")
                },
                "product": {
                    key: product.get(key) for key in ("name", "version", "revision", "sha256")
                },
                "audit": {
                    key: audit.get(key)
                    for key in (
                        "id",
                        "title",
                        "started_at",
                        "stopped_at",
                        "last_sequence",
                        "events_sha256",
                    )
                },
                **({} if report is None else report),
            }
        ]
    elif section in ("components", "artifacts"):
        items = project.get(section, [])
    elif section == "target":
        items = [_target(snapshot)]
    elif section == "audit_events":
        items = audit.get("events", [])
    elif section == "product_records":
        items = product.get("records", [])
    elif section in ("threat_model", "threat_components", "threat_tasks", "threat_elements"):
        model = snapshot.get("selected_threat_model")
        if model is None:
            items = []
        elif not isinstance(model, dict):
            raise ValueError("invalid historical threat model")
        elif section == "threat_model":
            items = [
                {
                    key: value
                    for key, value in model.items()
                    if key not in {"components", "tasks", "elements"}
                }
            ]
        else:
            items = model.get(section.removeprefix("threat_"), [])
    else:
        raise ValueError("unknown report context section")
    if not isinstance(items, list):
        raise ValueError("invalid report context section")
    return _page(
        section,
        offset,
        limit,
        len(items),
        items[offset : offset + limit],
        metadata={
            **metadata,
            "limitation": (
                "Historical snapshot only; it does not restore source authorization, "
                "target state or a threat-model selection."
            ),
        },
    )


def snapshot_details(
    saved: SavedProject, snapshot_id: str, audit_id: str, section: str, offset: int, limit: int
) -> JsonObject:
    """Read a bounded page of a frozen snapshot before generating a report."""
    if not re.fullmatch(r"[0-9a-f]{32}", snapshot_id):
        raise ValueError("invalid report snapshot identifier")
    with closing(sqlite3.connect(saved.database.absolute().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        _validate_project_identity(db, saved)
        row = db.execute(
            "SELECT payload, sha256 FROM dashboard_report_snapshots_v1 WHERE id = ?", (snapshot_id,)
        ).fetchone()
        if row is None:
            raise ValueError("unknown report snapshot")
        if hashlib.sha256(row[0].encode("utf-8")).hexdigest() != row[1]:
            raise ValueError("report snapshot integrity check failed")
        snapshot = json.loads(row[0])
    if not isinstance(snapshot, dict) or snapshot.get("named_project") != saved.name:
        raise ValueError("invalid report snapshot")
    audit = snapshot.get("audit")
    if not isinstance(audit, dict) or audit.get("id") != audit_id:
        raise ValueError("snapshot belongs to a different audit dossier")
    return _snapshot_page(
        snapshot, section, offset, limit, {"snapshot_id": snapshot_id, "snapshot_sha256": row[1]}
    )


def context(saved: SavedProject, version: str, section: str, offset: int, limit: int) -> JsonObject:
    """Reload a bounded page of the historical state associated with a report."""
    if not _VERSION.fullmatch(version) or ".." in version:
        raise ValueError("invalid report version")
    with closing(sqlite3.connect(saved.database.absolute().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        _validate_project_identity(db, saved)
        row = db.execute(
            "SELECT r.snapshot_id, r.created_at, r.pdf_sha256, r.relative_path, s.payload, r.narrative, s.sha256 "
            "FROM dashboard_reports_v1 r JOIN dashboard_report_snapshots_v1 s ON s.id = r.snapshot_id "
            "WHERE r.version = ?",
            (version,),
        ).fetchone()
        if row is None:
            raise ValueError("unknown report version")
        if hashlib.sha256(row[4].encode("utf-8")).hexdigest() != row[6]:
            raise ValueError("report snapshot integrity check failed")
        snapshot = json.loads(row[4])
    if not isinstance(snapshot, dict) or snapshot.get("named_project") != saved.name:
        raise ValueError("invalid report snapshot")
    return _snapshot_page(
        snapshot,
        section,
        offset,
        limit,
        {"report_version": version, "snapshot_id": row[0], "snapshot_sha256": row[6]},
        {
            "report_created_at": row[1],
            "pdf_sha256": row[2],
            "relative_path": row[3],
            "narrative": json.loads(row[5]),
        },
    )


def _pdf(
    path: Path, snapshot: JsonObject, version: str, created_at: str, narrative: JsonObject
) -> None:
    layout = import_module("reportlab.platypus")
    colors = import_module("reportlab.lib.colors")
    styles_module = import_module("reportlab.lib.styles")
    enums = import_module("reportlab.lib.enums")
    pdfmetrics = import_module("reportlab.pdfbase.pdfmetrics")
    ttfonts = import_module("reportlab.pdfbase.ttfonts")
    reportlab = import_module("reportlab")
    if not isinstance(reportlab.__file__, str):
        raise ValueError("ReportLab font resources are unavailable")
    font = Path(reportlab.__file__).parent / "fonts" / "Vera.ttf"
    pdfmetrics.registerFont(ttfonts.TTFont("SilicoreVera", str(font)))
    styles = styles_module.getSampleStyleSheet()
    for name in ("Normal", "BodyText", "Title", "Heading1", "Heading2"):
        styles[name].fontName = "SilicoreVera"
    styles["Title"].textColor = colors.HexColor("#17465c")
    styles["Heading1"].textColor = colors.HexColor("#17465c")
    styles["Heading2"].textColor = colors.HexColor("#28647a")
    styles["Normal"].leading = 14
    styles["BodyText"].leading = 14
    styles["Title"].alignment = enums.TA_CENTER
    story = []

    def p(value: object, style: str = "BodyText") -> object:
        return layout.Paragraph(escape(str(value)), styles[style])

    def line(value: object, style: str = "BodyText") -> None:
        story.append(p(value, style))

    def table(rows: list[tuple[object, object]]) -> None:
        cells = [[p(left), p(right)] for left, right in rows]
        result = layout.Table(cells, colWidths=[155, 340], repeatRows=0, hAlign="LEFT")
        result.setStyle(
            layout.TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c8d6dd")),
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#edf3f5")),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(layout.KeepTogether([result, layout.Spacer(1, 10)]))

    def grid(
        headers: list[str], rows: list[list[object]], widths: list[int], title: str = ""
    ) -> None:
        cells = [[p(value) for value in headers]]
        cells.extend([[p(value) for value in row] for row in rows])
        result = layout.LongTable(cells, colWidths=widths, repeatRows=1, hAlign="LEFT")
        result.setStyle(
            layout.TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c8d6dd")),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#edf3f5")),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        content = [result, layout.Spacer(1, 10)]
        if title:
            content.insert(0, p(title, "Heading2"))
        story.append(layout.KeepTogether(content))

    def proposal(key: str) -> None:
        text = narrative.get(key)
        sources = narrative.get("sources")
        if not isinstance(text, str) or not isinstance(sources, list):
            raise ValueError("invalid narrative")
        if text:
            line(text)
            line("Sources: " + ", ".join(str(source) for source in sources) + ".")

    project = snapshot["project"]
    product = snapshot["product"]
    audit = snapshot["audit"]
    assert isinstance(project, dict) and isinstance(product, dict) and isinstance(audit, dict)
    llm = narrative.get("llm")
    if not isinstance(llm, dict):
        raise ValueError("LLM provenance is missing")
    logo = resources.files("silicore_dashboard").joinpath("assets/silicore-logo.png")
    with resources.as_file(logo) as image:
        story.append(layout.Spacer(1, 45))
        story.append(layout.Image(str(image), width=130, height=130, hAlign="CENTER"))
        story.append(layout.Spacer(1, 30))
        line("Security assessment report", "Title")
        line(
            f"{project.get('name', 'Not recorded')} — {project.get('version', 'Not recorded')}",
            "Title",
        )
        story.append(layout.Spacer(1, 35))
        table(
            [
                ("Report version", version),
                ("Audit project", f"{snapshot['named_project']} / {product['version']}"),
                ("Audit dossier", audit["id"]),
                ("Generated (UTC)", created_at),
                ("Status", "Assessment in progress"),
                ("Distribution", "Sensitive document — controlled distribution"),
                ("Preparation", "Prepared with LLM assistance"),
                ("LLM provider", llm["provider"]),
                ("Model identifier", llm["model"]),
                ("Model version / revision", llm["version"]),
            ]
        )
        story.append(layout.PageBreak())
        line("Document control", "Heading1")
        table(
            [
                ("Version", version),
                ("Author / reviewer / approval", "Not recorded"),
                ("Declared project / version", f"{project.get('name')} / {project.get('version')}"),
                ("Product journal revision", product["revision"]),
                ("Snapshot", snapshot["snapshot_id"]),
                ("Model identity source", llm["model_source"]),
                ("Model version source", llm["version_source"]),
            ]
        )
        line("Contents", "Heading1")
        for item in (
            "1. Assessment context",
            "2. Product and threat model",
            "3. Assessment activities",
            "4. Findings and assessment summary",
            "5. Supporting information",
        ):
            line(item)
        story.append(layout.PageBreak())
        line("1. Assessment context", "Heading1")
        line("1.1 Purpose and scope", "Heading2")
        line(
            "This report gathers information recorded for the selected project and audit dossier. "
            "The assessment and conclusions are not yet established."
        )
        proposal("introduction")
        line("1.2 Report and audit identification", "Heading2")
        table(
            [
                ("Report version", version),
                ("Snapshot", snapshot["snapshot_id"]),
                ("Dossier", audit["id"]),
                ("Title", audit["title"]),
                ("Started", audit["started_at"]),
                ("Finished", audit["stopped_at"] or "Audit remains open"),
                ("Last captured event", audit["last_sequence"]),
                ("Captured event digest", audit["events_sha256"]),
            ]
        )
        hardware_heading = len(story)
        line("1.3 Hardware and debug environment", "Heading2")
        target = _target(snapshot)
        equipment = narrative.get("equipment")
        hardware_rows: list[tuple[object, object]] = [
            ("Physical equipment", equipment or "Not established from recorded observations"),
            ("Equipment label source", "Auditor declaration" if equipment else "Not recorded"),
        ]
        if target.get("unavailable_reason"):
            hardware_rows.extend(
                (name, f"Unavailable: {target['unavailable_reason']}")
                for name in (
                    "Reported core(s)",
                    "SoC / MCU identification",
                    "SVD file",
                    "SVD file SHA-256",
                )
            )
        else:
            execution = target.get("execution")
            cores = target.get("cores")
            svd = target.get("svd")
            server = target.get("server")
            identity = target.get("target_identity")
            core_items = cores.get("cores") if isinstance(cores, dict) else None
            names = (
                [
                    f"{core.get('name') or 'Unknown'} (identity source: {core.get('identity_source') or 'unknown'})"
                    for core in core_items
                    if isinstance(core, dict)
                ]
                if isinstance(core_items, list)
                else []
            )
            hardware_rows.extend(
                [
                    (
                        "Target snapshot time / event",
                        f"{target.get('captured_at') or 'Not recorded'} / {target.get('sequence')}",
                    ),
                    (
                        "Identity observation time / event",
                        (
                            (
                                f"{identity.get('recorded_at') or 'Not recorded'} / "
                                f"{identity.get('sequence') or 'Not recorded'}"
                            )
                            if isinstance(identity, dict)
                            else "Not recorded"
                        ),
                    ),
                    ("Reported core(s)", "; ".join(names) or "Not recorded"),
                    (
                        "Core source",
                        cores.get("source") if isinstance(cores, dict) else "Not recorded",
                    ),
                    ("Selected core", _target_fact(identity, "core")),
                    ("SoC / MCU identification", _target_fact(identity, "mcu")),
                    (
                        "Execution state / access port",
                        (
                            (
                                f"{execution.get('state') or 'Not recorded'} / "
                                f"{execution.get('access_port') or 'Not recorded'}"
                            )
                            if isinstance(execution, dict)
                            else "Not recorded"
                        ),
                    ),
                    (
                        "Loaded SVD device",
                        (
                            svd.get("device") or svd.get("unavailable_reason") or "Not recorded"
                            if isinstance(svd, dict)
                            else "Not recorded"
                        ),
                    ),
                    ("SVD file", _target_fact(identity, "svd_file")),
                    ("SVD file SHA-256", _target_fact(identity, "svd_file_sha256")),
                    (
                        "Debug server",
                        (
                            server.get("debug_server")
                            or server.get("unavailable_reason")
                            or "Not recorded"
                            if isinstance(server, dict)
                            else "Not recorded"
                        ),
                    ),
                ]
            )
        table(hardware_rows)
        story[hardware_heading:] = [layout.KeepTogether(story[hardware_heading:])]
        line(
            "These are historical observations from the audit dossier and may have been "
            "recorded at different times. The SVD device name "
            "is a selected description, not proof of the connected hardware identity. "
            "The SVD digest identifies the file at capture time; the file may have changed "
            "since its model was loaded. An auditor-supplied equipment label is a declaration, "
            "not a verification."
        )
        line("1.4 Reference material", "Heading2")
        line("Not recorded in this report. No compliance with a standard is claimed.")
        line("1.5 Terminology", "Heading2")
        table(
            [
                ("ELF", "Executable and Linkable Format"),
                ("RTOS", "Real-time operating system"),
            ]
        )
        line("1.6 Interpretation and limitations", "Heading2")
        line(
            "Project declarations and transferred files describe a historical state. They do not "
            "establish the identity of software running on a target or product compliance. "
            "A branch such as main does not identify an immutable commit."
        )
        line("2. Product and threat model", "Heading1")
        line("2.1 Product identity and documentation", "Heading2")
        table(
            [
                ("Declared name", project.get("name", "Not recorded")),
                ("Declared version", project.get("version", "Not recorded")),
                ("Audit project / version", f"{product['name']} / {product['version']}"),
                ("Declared RTOS", project.get("rtos", "Not recorded")),
                ("Security target", "Not recorded"),
                ("Supplier and documentation", "Not recorded"),
            ]
        )
        proposal("product")
        line("2.2 Declared components", "Heading2")
        components = project.get("components")
        if isinstance(components, list) and components:
            for component in components:
                if isinstance(component, dict):
                    table(
                        [
                            ("Component", component.get("name", "Not recorded")),
                            ("Type", component.get("kind", "Not recorded")),
                            ("Repository", component.get("repository") or "Not recorded"),
                            ("Declared revision", component.get("revision") or "Not recorded"),
                            ("Configuration", component.get("configuration") or "Not recorded"),
                        ]
                    )
        else:
            line("No components recorded in the snapshot.")
        line("2.3 Transferred artifact identification", "Heading2")
        artifacts = project.get("artifacts")
        if isinstance(artifacts, list) and artifacts:
            for artifact in artifacts:
                if isinstance(artifact, dict):
                    table(
                        [
                            ("File", artifact.get("path", "Not recorded")),
                            ("Size (bytes)", artifact.get("size", "Not recorded")),
                            ("SHA-256", artifact.get("sha256", "Not recorded")),
                        ]
                    )
        else:
            line("No transferred artifacts recorded in the snapshot.")
        line("2.4 Threat model and assumptions", "Heading2")
        model = snapshot["selected_threat_model"]
        if isinstance(model, dict):
            line(
                f"Selected model: {model['name']} (ID {model['model_id']}, "
                f"revision {model['version']}, RTOS {model['rtos']}). "
                "Selection does not bind this model to the audit dossier."
            )
            line(
                "The following are auditor assumptions, not verified target observations. "
                "Trust, attacker control and fallibility are independent; classifications "
                "do not propagate to related elements."
            )
            table(
                [
                    ("Model declaration", model.get("declaration_name") or "Not recorded"),
                    ("Declaration SHA-256", model.get("declaration_sha256") or "Not recorded"),
                ]
            )
            assumptions = model.get("components")
            if isinstance(assumptions, list) and assumptions:
                grid(
                    ["Component", "Type", "Trust", "Attacker control"],
                    [
                        [
                            item.get("name", "Unknown"),
                            item.get("kind", "Unknown"),
                            item.get("trust", "Unknown"),
                            item.get("controllability", "Unknown"),
                        ]
                        for item in assumptions
                        if isinstance(item, dict)
                    ],
                    [140, 95, 95, 165],
                    "Component assumptions",
                )
            tasks = model.get("tasks")
            line("Task assignments", "Heading2")
            if isinstance(tasks, list) and tasks:
                grid(
                    ["Task", "Application"],
                    [
                        [item.get("task"), item.get("application")]
                        for item in tasks
                        if isinstance(item, dict)
                    ],
                    [200, 295],
                )
            else:
                line("No task assignments recorded; this does not establish that no tasks exist.")
            elements = model.get("elements")
            if isinstance(elements, list) and elements:
                grid(
                    ["ID / element", "Parent ID", "Trust", "Control", "Fallibility"],
                    [
                        [
                            f"{item.get('identifier')} / {item.get('kind')} / {item.get('name')}",
                            item.get("parent") if item.get("parent") is not None else "—",
                            (
                                item.get("trust")
                                if item.get("trust") is not None
                                else "Component assumption"
                            ),
                            (
                                item.get("controllability")
                                if item.get("controllability") is not None
                                else "Component assumption"
                            ),
                            item.get("fallibility", "unknown"),
                        ]
                        for item in elements
                        if isinstance(item, dict)
                    ],
                    [170, 55, 85, 100, 85],
                    "Explicit threat elements",
                )
                for element in elements:
                    if isinstance(element, dict) and element.get("kind") == "elf":
                        table(
                            [
                                (
                                    "ELF element",
                                    f"{element.get('identifier')} / {element.get('name')}",
                                ),
                                ("Declared path", element.get("path") or "Not recorded"),
                                ("Recorded SHA-256", element.get("sha256") or "Not recorded"),
                            ]
                        )
            else:
                line("Explicit threat elements", "Heading2")
                line("No explicit elements recorded.")
            proposal("threat_model")
        else:
            line("No threat model selected.")
        line("3. Assessment activities", "Heading1")
        for title in (
            "3.1 Scope and security target review",
            "3.2 Setup and product identification",
            "3.3 Documentation and development practices",
            "3.4 Security functionality assessment",
            "3.5 Exposure and resistance assessment",
        ):
            line(title, "Heading2")
            line("Not yet assessed.")
        line("4. Findings and assessment summary", "Heading1")
        line("4.1 Technical observations", "Heading2")
        line("To be completed; no observation is asserted here.")
        line("4.2 Demonstrated vulnerabilities", "Heading2")
        line("To be completed; absence of entries does not establish absence of vulnerabilities.")
        line("4.3 Overall assessment", "Heading2")
        line("Not yet assessed; no conclusion is issued.")
        line("5. Supporting information", "Heading1")
        line("5.1 References and evidence", "Heading2")
        line("To be completed. Dossier events are retained in the project journal.")
        line("5.2 Classification method", "Heading2")
        line("To be defined for the chosen scope and assessment framework.")

        def page(canvas: _Canvas, document: _Document) -> None:
            canvas.saveState()
            canvas.setFont("SilicoreVera", 8)
            canvas.drawString(50, 30, f"Silicore | Report {version} | In progress")
            canvas.drawRightString(545, 30, str(document.page))
            canvas.restoreState()

        layout.SimpleDocTemplate(
            str(path),
            title=f"Silicore - Security assessment report {version}",
            leftMargin=50,
            rightMargin=50,
            topMargin=50,
            bottomMargin=50,
        ).build(story, onFirstPage=page, onLaterPages=page)


def generate(
    saved: SavedProject,
    snapshot_id: str,
    version: str,
    audit_id: str,
    writer: str,
    llm: JsonObject,
    narrative: str = "",
    sources: tuple[str, ...] = (),
    product_narrative: str = "",
    threat_narrative: str = "",
    equipment: str = "",
) -> JsonObject:
    """Generate an immutable private PDF and manifest from a previously frozen snapshot."""
    if not _VERSION.fullmatch(version) or ".." in version:
        raise ValueError("report version must contain only letters, numbers, '.', '_' or '-'")
    if not re.fullmatch(r"[0-9a-f]{32}", snapshot_id):
        raise ValueError("invalid report snapshot identifier")
    for key in ("provider", "model", "version", "model_source", "version_source"):
        value = llm.get(key)
        if not isinstance(value, str) or not value.strip() or len(value) > 160:
            raise ValueError(f"LLM provenance requires {key}")
    drafts = (narrative, product_narrative, threat_narrative)
    if any(len(draft) > 2048 for draft in drafts) or (
        any(draft.strip() for draft in drafts) != bool(sources)
    ):
        raise ValueError("a proposed narrative and its source references must be supplied together")
    if len(equipment) > 256:
        raise ValueError("equipment label exceeds 256 characters")
    if len(set(sources)) != len(sources) or not set(sources) <= {
        "project",
        "product",
        "audit",
        "threat_model",
    }:
        raise ValueError("unknown or duplicate narrative source")
    if product_narrative.strip() and "project" not in sources:
        raise ValueError("a product description requires the project source")
    if threat_narrative.strip() and "threat_model" not in sources:
        raise ValueError("a threat description requires the threat_model source")
    created_at = datetime.now(UTC).isoformat()
    reports = saved.directory / "reports"
    if reports.is_symlink():
        raise ValueError("report directory must not be a symbolic link")
    reports.mkdir(mode=0o700, exist_ok=True)
    output = reports / f"report-{version}"
    pdf = output / "report.pdf"
    manifest = output / "manifest.json"
    created = False
    completed = False
    try:
        with closing(
            sqlite3.connect(saved.database.absolute().as_uri() + "?mode=rw", uri=True)
        ) as db:
            with db:
                db.execute("BEGIN IMMEDIATE")
                _validate_project_identity(db, saved)
                row = db.execute(
                    "SELECT payload, sha256 FROM dashboard_report_snapshots_v1 WHERE id = ?",
                    (snapshot_id,),
                ).fetchone()
                if row is None:
                    raise ValueError("unknown report snapshot")
                if hashlib.sha256(row[0].encode("utf-8")).hexdigest() != row[1]:
                    raise ValueError("report snapshot integrity check failed")
                snapshot = json.loads(row[0])
                if not isinstance(snapshot, dict) or snapshot.get("named_project") != saved.name:
                    raise ValueError("invalid report snapshot")
                audit = snapshot.get("audit")
                if not isinstance(audit, dict) or audit.get("id") != audit_id:
                    raise ValueError("snapshot belongs to a different audit dossier")
                if "threat_model" in sources and snapshot.get("selected_threat_model") is None:
                    raise ValueError("snapshot has no selected threat model")
                snapshot["snapshot_id"] = snapshot_id
                db.execute(_REPORTS)
                if db.execute(
                    "SELECT 1 FROM dashboard_reports_v1 WHERE version = ?", (version,)
                ).fetchone():
                    raise ValueError("report version already exists")
                output.mkdir(mode=0o700)
                created = True
                fd = os.open(pdf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
                proposal: JsonObject = {
                    "introduction": narrative.strip(),
                    "product": product_narrative.strip(),
                    "threat_model": threat_narrative.strip(),
                    "sources": list(sources),
                    "llm": llm,
                    "equipment": equipment.strip(),
                }
                _pdf(pdf, snapshot, version, created_at, proposal)
                pdf_sha256 = hashlib.sha256(pdf.read_bytes()).hexdigest()
                document: dict[str, JsonValue] = {
                    "report_version": version,
                    "created_at": created_at,
                    "pdf_sha256": pdf_sha256,
                    "snapshot": snapshot,
                    "snapshot_sha256": row[1],
                    "narrative": proposal,
                }
                fd = os.open(manifest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as file:
                    file.write(
                        json.dumps(document, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
                    )
                db.execute(
                    "INSERT INTO dashboard_reports_v1 VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        version,
                        snapshot_id,
                        created_at,
                        pdf_sha256,
                        str(pdf.relative_to(saved.directory)),
                        _encoded(proposal),
                    ),
                )
                _audit_event(
                    db,
                    audit_id,
                    writer,
                    "report_generated",
                    {
                        "snapshot_id": snapshot_id,
                        "report_version": version,
                        "pdf_sha256": pdf_sha256,
                        "relative_path": str(pdf.relative_to(saved.directory)),
                    },
                )
        completed = True
    finally:
        if created and not completed:
            pdf.unlink(missing_ok=True)
            manifest.unlink(missing_ok=True)
            output.rmdir()
    return {
        "report_version": version,
        "snapshot_id": snapshot_id,
        "pdf_sha256": pdf_sha256,
        "pdf_path": str(pdf),
        "manifest_path": str(manifest),
        "status": "assessment in progress",
    }
