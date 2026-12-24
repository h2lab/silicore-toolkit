# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Local, provider-independent conversation journal backed by SQLite."""

from dataclasses import asdict, dataclass
from contextlib import closing
from datetime import datetime, timezone
from enum import StrEnum, auto
import json
import math
from pathlib import Path
import re
import sqlite3
from types import TracebackType
from typing import Self
from uuid import uuid4

from .context import parse_target_context
from .contracts import ContextFact, JsonObject, JsonValue, TargetContext

_APPLICATION_ID = 0x5047444C
_SCHEMA_VERSION = 4
_SCHEMA = (
    """CREATE TABLE sessions (
        session_id TEXT PRIMARY KEY,
        provider_id TEXT NOT NULL,
        title TEXT NOT NULL,
        context_id TEXT NOT NULL,
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE contexts (
        session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
        context_id TEXT NOT NULL,
        payload TEXT NOT NULL,
        PRIMARY KEY (session_id, context_id)
    )""",
    """CREATE TABLE entries (
        session_id TEXT NOT NULL,
        sequence INTEGER NOT NULL CHECK (sequence > 0),
        context_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        payload TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (session_id, sequence),
        FOREIGN KEY (session_id, context_id)
            REFERENCES contexts(session_id, context_id) ON DELETE CASCADE
    )""",
)
_AUDIT_SCHEMA = (
    """CREATE TABLE audits (
        id TEXT PRIMARY KEY, title TEXT NOT NULL, started_at TEXT NOT NULL,
        stopped_at TEXT, writer TEXT NOT NULL
    )""",
    """CREATE TABLE audit_events (
        audit_id TEXT NOT NULL REFERENCES audits(id),
        sequence INTEGER NOT NULL, created_at TEXT NOT NULL, kind TEXT NOT NULL,
        payload TEXT NOT NULL, context_key TEXT,
        PRIMARY KEY (audit_id, sequence), UNIQUE (audit_id, context_key)
    )""",
)
_REVERSE_SCHEMA = (
    """CREATE TABLE reverse_symbols (
        image_id TEXT NOT NULL, analysis_sha256 TEXT NOT NULL,
        svd_sha256 TEXT NOT NULL, indirect_sha256 TEXT NOT NULL,
        address TEXT NOT NULL, original_name TEXT NOT NULL,
        label TEXT NOT NULL, note TEXT NOT NULL, updated_at TEXT NOT NULL,
        PRIMARY KEY (image_id, analysis_sha256, svd_sha256, indirect_sha256, address)
    )""",
)
_CONCLUSION_SCHEMA = (
    """CREATE TABLE firmware_conclusions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL, context_id TEXT NOT NULL,
        image_id TEXT NOT NULL, analysis_sha256 TEXT NOT NULL, svd_sha256 TEXT NOT NULL,
        entity_kind TEXT NOT NULL, entity_id TEXT NOT NULL,
        summary TEXT NOT NULL, confidence TEXT NOT NULL, evidence TEXT NOT NULL,
        suggested_name TEXT NOT NULL, created_at TEXT NOT NULL,
        FOREIGN KEY (session_id, context_id)
            REFERENCES contexts(session_id, context_id) ON DELETE CASCADE
    )""",
    """CREATE INDEX firmware_conclusions_image
       ON firmware_conclusions(image_id, analysis_sha256, entity_kind, entity_id, id)""",
)


class StoreError(RuntimeError):
    """The database schema or stored conversation data is incompatible or invalid."""


def import_journal(source: Path, destination: Path) -> None:
    """Copy a legacy conversation journal into an empty managed journal.

    The source is read-only and both databases are held in transactions during
    the copy. Existing destination conversations, audits or annotations are
    never merged or replaced.
    """
    if source.resolve() == destination.resolve() or (
        source.exists() and destination.exists() and source.samefile(destination)
    ):
        raise ValueError("source and destination must be different databases")
    tables = (
        ("sessions", 1),
        ("contexts", 1),
        ("entries", 1),
        ("audits", 2),
        ("audit_events", 2),
        ("reverse_symbols", 3),
        ("firmware_conclusions", 4),
    )
    with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as old:
        old.execute("PRAGMA foreign_keys = ON")
        old.execute("PRAGMA trusted_schema = OFF")
        old.execute("BEGIN")
        application = old.execute("PRAGMA application_id").fetchone()[0]
        version = old.execute("PRAGMA user_version").fetchone()[0]
        if application != _APPLICATION_ID or version not in (1, 2, 3, 4):
            raise StoreError("unsupported source conversation database")
        if old.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise StoreError("source conversation database failed integrity check")
        if old.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise StoreError("source conversation database has broken references")
        with ContextStore(destination, require_existing=True) as target:
            db = target._connection
            with db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS dashboard_project_imports_v1 "
                    "(kind TEXT PRIMARY KEY, source TEXT NOT NULL)"
                )
                if db.execute(
                    "SELECT 1 FROM dashboard_project_imports_v1 WHERE kind = 'llm'"
                ).fetchone():
                    raise StoreError("destination conversation journal is not empty")
                for table, _ in tables:
                    if db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() is not None:
                        raise StoreError("destination conversation journal is not empty")
                for table, introduced in tables:
                    if version < introduced:
                        continue
                    old_columns = [row[1] for row in old.execute(f"PRAGMA table_info({table})")]
                    new_columns = [row[1] for row in db.execute(f"PRAGMA table_info({table})")]
                    if not old_columns or old_columns != new_columns:
                        raise StoreError(f"unsupported source table: {table}")
                    placeholders = ", ".join("?" for _ in old_columns)
                    db.executemany(
                        f"INSERT INTO {table} VALUES ({placeholders})",
                        old.execute(f"SELECT * FROM {table}"),
                    )
                if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    raise StoreError("imported conversation database has broken references")
                db.execute(
                    "INSERT INTO dashboard_project_imports_v1 VALUES ('llm', ?)",
                    (str(source.resolve()),),
                )


class EntryKind(StrEnum):
    """Kinds of observations stored locally, never executable instructions."""

    USER = auto()
    ASSISTANT = auto()
    TOOL_CALL = auto()
    TOOL_RESULT = auto()
    SUMMARY = auto()
    ERROR = auto()


@dataclass(frozen=True)
class StoredSession:
    """Conversation metadata, including the most recently registered target context."""

    session_id: str
    provider_id: str
    title: str
    context_id: str
    created_at: str


@dataclass(frozen=True)
class HistoryEntry:
    """One ordered observation bound to a specific target snapshot."""

    sequence: int
    context_id: str
    kind: EntryKind
    payload: JsonObject
    created_at: str


@dataclass(frozen=True)
class ReverseSymbol:
    """Auditor-owned name and notes tied to an exact analysis snapshot."""

    address: str
    original_name: str
    label: str
    note: str
    updated_at: str


@dataclass(frozen=True)
class FirmwareConclusionDraft:
    """Model-produced interpretation bound to verified firmware identities."""

    image_id: str
    analysis_sha256: str
    svd_sha256: str
    entity_kind: str
    entity_id: str
    summary: str
    confidence: str
    evidence: str
    suggested_name: str


@dataclass(frozen=True)
class FirmwareConclusion:
    """One retained interpretation with its session and context provenance."""

    id: int
    session_id: str
    context_id: str
    provider_id: str
    image_id: str
    analysis_sha256: str
    svd_sha256: str
    entity_kind: str
    entity_id: str
    summary: str
    confidence: str
    evidence: str
    suggested_name: str
    created_at: str


def _identifier(value: str, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")


def _json_value(value: object) -> JsonValue:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    if isinstance(value, list):
        return [_json_value(item) for item in value]
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        return {key: _json_value(item) for key, item in value.items()}
    raise ValueError("history payloads require JSON values and string object keys")


def _payload(value: object) -> JsonObject:
    result = _json_value(value)
    if not isinstance(result, dict):
        raise ValueError("history payload must be a JSON object")
    return result


def _encode(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _context_payload(context: TargetContext) -> str:
    data = asdict(context)
    data["memory_map"]["regions"] = list(data["memory_map"]["regions"])
    parse_target_context(data)
    return _encode(data)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _page(limit: int, offset: int) -> None:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("limit must be an integer between 1 and 1000")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")


class ContextStore:
    """Persist sessions, target snapshots and ordered history without target access.

    The synchronous connection belongs to its creating thread. Separate store
    instances may share a file; SQLite serializes their write transactions.
    Callers supply the path and must protect the containing directory.
    """

    def __init__(self, path: str | Path, *, require_existing: bool = False) -> None:
        """Open or migrate a conversation database, optionally requiring an existing file."""
        self._active_audit: str | None = None
        self._writer = uuid4().hex
        connection_path = Path(path).resolve().as_uri() + "?mode=rw" if require_existing else path
        self._connection = sqlite3.connect(
            connection_path, uri=require_existing, isolation_level="IMMEDIATE"
        )
        self._connection.row_factory = sqlite3.Row
        try:
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._initialize()
        except (sqlite3.Error, StoreError):
            self._connection.close()
            raise

    def has_data(self) -> bool:
        """Return whether the journal contains conversations, audits or annotations."""
        for table in (
            "sessions",
            "contexts",
            "entries",
            "audits",
            "audit_events",
            "reverse_symbols",
            "firmware_conclusions",
        ):
            if self._connection.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                return True
        return False

    def _initialize(self) -> None:
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            version = self._connection.execute("PRAGMA user_version").fetchone()[0]
            application = self._connection.execute("PRAGMA application_id").fetchone()[0]
            if version == _SCHEMA_VERSION and application == _APPLICATION_ID:
                return
            if version in (1, 2, 3) and application == _APPLICATION_ID:
                statements: tuple[str, ...] = _CONCLUSION_SCHEMA
                if version <= 2:
                    statements = (*_REVERSE_SCHEMA, *statements)
                if version == 1:
                    statements = (*_AUDIT_SCHEMA, *statements)
                for statement in statements:
                    self._connection.execute(statement)
                self._connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
                return
            tables = self._connection.execute(
                "SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
            ).fetchall()
            if version != 0 or application != 0 or tables:
                raise StoreError(
                    f"unsupported conversation database: application={application}, version={version}"
                )
            for statement in (*_SCHEMA, *_AUDIT_SCHEMA, *_REVERSE_SCHEMA, *_CONCLUSION_SCHEMA):
                self._connection.execute(statement)
            self._connection.execute(f"PRAGMA application_id = {_APPLICATION_ID}")
            self._connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")

    def __enter__(self) -> Self:
        """Return the store, whose connection is closed on leaving the block."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the store without suppressing any exception."""
        self.close()

    def close(self) -> None:
        """Close the connection idempotently; later operations fail explicitly."""
        self._connection.close()

    @property
    def active_audit(self) -> str | None:
        """Return the dossier attached to this client run."""
        return self._active_audit

    @property
    def audit_writer(self) -> str:
        """Return the writer identity used to guard transactions on the attached dossier."""
        return self._writer

    def start_audit(self, title: str, snapshot: JsonObject) -> str:
        """Open a dossier and commit its initial snapshot atomically."""
        if self._active_audit is not None:
            raise StoreError("an audit is already active")
        audit_id = uuid4().hex
        with self._connection:
            self._connection.execute(
                "INSERT INTO audits VALUES (?, ?, ?, NULL, ?)",
                (audit_id, title, _now(), self._writer),
            )
            self._audit_event(audit_id, "snapshot", {"stage": "initial", "data": snapshot})
        self._active_audit = audit_id
        return audit_id

    def resume_audit(self, audit_id: str, snapshot: JsonObject) -> None:
        """Attach an open dossier and mark the unobserved interval."""
        if self._active_audit is not None:
            raise StoreError("an audit is already active")
        with self._connection:
            updated = self._connection.execute(
                "UPDATE audits SET writer = ? WHERE id = ? AND stopped_at IS NULL",
                (self._writer, audit_id),
            )
            if updated.rowcount != 1:
                raise StoreError(f"no open audit with ID {audit_id}")
            self._audit_event(audit_id, "gap", {"reason": "collection interrupted before resume"})
            self._audit_event(audit_id, "snapshot", {"stage": "resumed", "data": snapshot})
        self._active_audit = audit_id

    def stop_audit(self, snapshot: JsonObject) -> str:
        """Commit a final snapshot and close the active dossier."""
        audit_id = self._active_audit
        if audit_id is None:
            raise StoreError("no audit is active")
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            self._audit_event(audit_id, "snapshot", {"stage": "final", "data": snapshot})
            self._connection.execute(
                "UPDATE audits SET stopped_at = ? WHERE id = ?", (_now(), audit_id)
            )
        self._active_audit = None
        return audit_id

    def record_audit(self, kind: str, payload: JsonObject) -> None:
        """Append a client observation to the active dossier, if any."""
        if self._active_audit is not None:
            with self._connection:
                self._connection.execute("BEGIN IMMEDIATE")
                self._audit_event(self._active_audit, kind, payload)

    def _audit_event(
        self, audit_id: str, kind: str, payload: JsonObject, context_key: str | None = None
    ) -> None:
        updated = self._connection.execute(
            """INSERT INTO audit_events
               SELECT a.id, COALESCE((SELECT MAX(e.sequence) FROM audit_events e
                   WHERE e.audit_id = a.id), 0) + 1, ?, ?, ?, ?
               FROM audits a WHERE a.id = ? AND a.writer = ? AND a.stopped_at IS NULL
               ON CONFLICT(audit_id, context_key) DO NOTHING""",
            (_now(), kind, _encode(payload), context_key, audit_id, self._writer),
        )
        if updated.rowcount == 0:
            owner = self._connection.execute(
                "SELECT 1 FROM audits WHERE id = ? AND writer = ? AND stopped_at IS NULL",
                (audit_id, self._writer),
            ).fetchone()
            if owner is None:
                raise StoreError("audit is no longer attached to this client")

    def read_audit(self, audit_id: str | None = None) -> tuple[JsonObject, list[JsonObject]]:
        """Read a consistent dossier, defaulting to active or most recently closed."""
        selected = self._active_audit if audit_id is None else audit_id
        with self._connection:
            self._connection.execute("BEGIN")
            if selected is None:
                row = self._connection.execute(
                    """SELECT id, title, started_at, stopped_at FROM audits
                       WHERE stopped_at IS NOT NULL ORDER BY stopped_at DESC, id LIMIT 1"""
                ).fetchone()
            else:
                row = self._connection.execute(
                    "SELECT id, title, started_at, stopped_at FROM audits WHERE id = ?", (selected,)
                ).fetchone()
            if row is None:
                raise StoreError("no matching audit dossier")
            events = self._connection.execute(
                """SELECT sequence, created_at, kind, payload FROM audit_events
                   WHERE audit_id = ? ORDER BY sequence""",
                (row["id"],),
            )
            return dict(row), [
                {**dict(event), "payload": _payload(json.loads(event["payload"]))}
                for event in events
            ]

    def create_session(
        self, session_id: str, provider_id: str, context: TargetContext, title: str = ""
    ) -> StoredSession:
        """Atomically register a new conversation and its initial target snapshot."""
        _identifier(session_id, "session_id")
        _identifier(provider_id, "provider_id")
        if not isinstance(title, str):
            raise ValueError("title must be a string")
        payload = _context_payload(context)
        created_at = _now()
        with self._connection:
            self._connection.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?, ?)",
                (session_id, provider_id, title, context.context_id, created_at),
            )
            self._connection.execute(
                "INSERT INTO contexts VALUES (?, ?, ?)", (session_id, context.context_id, payload)
            )
        return StoredSession(session_id, provider_id, title, context.context_id, created_at)

    def get_session(self, session_id: str) -> StoredSession:
        """Return conversation metadata or raise KeyError for an unknown session."""
        row = self._connection.execute(
            "SELECT * FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if row is None:
            raise KeyError(f"unknown session: {session_id}")
        return StoredSession(**dict(row))

    def list_sessions(self, limit: int = 100, offset: int = 0) -> tuple[StoredSession, ...]:
        """List conversations in creation order, with bounded pagination."""
        _page(limit, offset)
        rows = self._connection.execute(
            "SELECT * FROM sessions ORDER BY created_at, session_id LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return tuple(StoredSession(**dict(row)) for row in rows)

    def firmware_sessions(self, image_id: str) -> tuple[StoredSession, ...]:
        """Find conversations with successful tool observations about an image."""
        _identifier(image_id, "image_id")
        rows = self._connection.execute(
            """SELECT DISTINCT s.* FROM sessions s JOIN entries e ON e.session_id = s.session_id
               WHERE (
                   e.kind = 'tool_result'
                   AND json_extract(e.payload, '$.is_error') = 0
                   AND CASE WHEN json_valid(json_extract(e.payload, '$.content'))
                       THEN json_extract(json_extract(e.payload, '$.content'), '$.result.image_id')
                       END = ?
               ) OR (
                   e.kind = 'tool_call'
                   AND json_extract(e.payload, '$.arguments.image_id') = ?
                   AND EXISTS (
                       SELECT 1 FROM entries r
                       WHERE r.session_id = e.session_id AND r.kind = 'tool_result'
                       AND json_extract(r.payload, '$.call_id') = json_extract(e.payload, '$.call_id')
                       AND json_extract(r.payload, '$.is_error') = 0
                       AND r.sequence > e.sequence
                       AND NOT EXISTS (
                           SELECT 1 FROM entries n WHERE n.session_id = e.session_id
                           AND n.kind = 'tool_call' AND n.sequence > e.sequence
                           AND n.sequence < r.sequence
                           AND json_extract(n.payload, '$.call_id') = json_extract(e.payload, '$.call_id')
                       )
                   )
               ) ORDER BY s.created_at, s.session_id""",
            (image_id, image_id),
        )
        return tuple(StoredSession(**dict(row)) for row in rows)

    def save_firmware_conclusion(
        self, session_id: str, context_id: str, conclusion: FirmwareConclusionDraft
    ) -> int:
        """Append a model interpretation without modifying an approved symbol."""
        self.get_context(session_id, context_id)
        if (
            not conclusion.image_id.strip()
            or re.fullmatch(r"[0-9a-f]{64}", conclusion.analysis_sha256) is None
            or conclusion.svd_sha256
            and re.fullmatch(r"[0-9a-f]{64}", conclusion.svd_sha256) is None
            or conclusion.entity_kind not in {"function", "peripheral"}
            or not conclusion.entity_id.strip()
            or not conclusion.summary.strip()
            or not conclusion.evidence.strip()
            or conclusion.confidence not in {"low", "medium", "high", "unknown"}
            or len(conclusion.entity_id) > 128
            or len(conclusion.summary) > 4000
            or len(conclusion.evidence) > 4000
            or len(conclusion.suggested_name) > 256
        ):
            raise ValueError("invalid firmware conclusion")
        with self._connection:
            cursor = self._connection.execute(
                """INSERT INTO firmware_conclusions (
                    session_id, context_id, image_id, analysis_sha256, svd_sha256,
                    entity_kind, entity_id, summary, confidence, evidence, suggested_name,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    session_id,
                    context_id,
                    conclusion.image_id,
                    conclusion.analysis_sha256,
                    conclusion.svd_sha256,
                    conclusion.entity_kind,
                    conclusion.entity_id,
                    conclusion.summary,
                    conclusion.confidence,
                    conclusion.evidence,
                    conclusion.suggested_name,
                    _now(),
                ),
            )
            if cursor.lastrowid is None:
                raise StoreError("firmware conclusion was not saved")
            return cursor.lastrowid

    def firmware_conclusions(
        self, image_id: str, analysis_sha256: str
    ) -> tuple[FirmwareConclusion, ...]:
        """Read all model interpretations for one verified saved analysis."""
        _identifier(image_id, "image_id")
        _identifier(analysis_sha256, "analysis_sha256")
        rows = self._connection.execute(
            """SELECT c.*, s.provider_id FROM firmware_conclusions c
               JOIN sessions s ON s.session_id = c.session_id
               WHERE c.image_id = ? AND c.analysis_sha256 = ? ORDER BY c.id DESC LIMIT 10001""",
            (image_id, analysis_sha256),
        ).fetchall()
        if len(rows) > 10000:
            raise StoreError("too many firmware conclusions to display; archive the journal")
        return tuple(FirmwareConclusion(**dict(row)) for row in rows)

    def reverse_symbols(
        self, image_id: str, analysis_sha256: str, svd_sha256: str, indirect_sha256: str
    ) -> tuple[ReverseSymbol, ...]:
        """Read auditor symbols for one exact image and evidence snapshot."""
        _identifier(image_id, "image_id")
        _identifier(analysis_sha256, "analysis_sha256")
        rows = self._connection.execute(
            """SELECT address, original_name, label, note, updated_at FROM reverse_symbols
               WHERE image_id = ? AND analysis_sha256 = ? AND svd_sha256 = ?
               AND indirect_sha256 = ? ORDER BY address""",
            (image_id, analysis_sha256, svd_sha256, indirect_sha256),
        )
        return tuple(ReverseSymbol(**dict(row)) for row in rows)

    def save_reverse_symbol(
        self,
        image_id: str,
        analysis_sha256: str,
        svd_sha256: str,
        indirect_sha256: str,
        address: str,
        original_name: str,
        label: str,
        note: str,
    ) -> None:
        """Store an auditor label and note without modifying the firmware or Ghidra."""
        for value, name in (
            (image_id, "image_id"),
            (analysis_sha256, "analysis_sha256"),
            (address, "address"),
            (original_name, "original_name"),
            (label, "label"),
        ):
            _identifier(value, name)
        if not isinstance(note, str) or len(label) > 256 or len(note) > 16_000:
            raise ValueError("symbol label or note exceeds its allowed size")
        with self._connection:
            self._connection.execute(
                """INSERT INTO reverse_symbols VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(image_id, analysis_sha256, svd_sha256, indirect_sha256, address)
                   DO UPDATE SET original_name = excluded.original_name, label = excluded.label,
                       note = excluded.note, updated_at = excluded.updated_at""",
                (
                    image_id,
                    analysis_sha256,
                    svd_sha256,
                    indirect_sha256,
                    address,
                    original_name,
                    label,
                    note,
                    _now(),
                ),
            )

    def save_context(self, session_id: str, context: TargetContext) -> None:
        """Register and select a snapshot, rejecting reuse of an ID for different facts."""
        payload = _context_payload(context)
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            self.get_session(session_id)
            row = self._connection.execute(
                "SELECT payload FROM contexts WHERE session_id = ? AND context_id = ?",
                (session_id, context.context_id),
            ).fetchone()
            if row is None:
                self._connection.execute(
                    "INSERT INTO contexts VALUES (?, ?, ?)",
                    (session_id, context.context_id, payload),
                )
            elif row["payload"] != payload:
                previous = json.loads(row["payload"])
                if isinstance(previous, dict) and "cpuid" not in previous:
                    previous["cpuid"] = asdict(
                        ContextFact(None, "target.context", "server did not report CPUID")
                    )
                if isinstance(previous, dict) and "core_model" not in previous:
                    previous["core_model"] = asdict(
                        ContextFact(None, "target.context", "server did not report core model")
                    )
                if isinstance(previous, dict) and "gdb_byte_order" not in previous:
                    previous["gdb_byte_order"] = asdict(
                        ContextFact(None, "target.context", "server did not report GDB byte order")
                    )
                if _encode(previous) != payload:
                    raise StoreError("target context ID already exists with different facts")
            self._connection.execute(
                "UPDATE sessions SET context_id = ? WHERE session_id = ?",
                (context.context_id, session_id),
            )

    def get_context(self, session_id: str, context_id: str | None = None) -> TargetContext:
        """Read a registered snapshot, defaulting to the session's current context."""
        session = self.get_session(session_id)
        selected = session.context_id if context_id is None else context_id
        row = self._connection.execute(
            "SELECT payload FROM contexts WHERE session_id = ? AND context_id = ?",
            (session_id, selected),
        ).fetchone()
        if row is None:
            raise KeyError(f"unknown target context for session {session_id}: {selected}")
        try:
            context = parse_target_context(json.loads(row["payload"]))
        except (ValueError, TypeError) as error:
            raise StoreError("invalid stored target context") from error
        if context.context_id != selected:
            raise StoreError("stored target context ID does not match its key")
        return context

    def append(
        self,
        session_id: str,
        kind: EntryKind,
        payload: JsonObject,
        context_id: str | None = None,
    ) -> HistoryEntry:
        """Commit one observation against a registered snapshot, with a session-local sequence."""
        if not isinstance(kind, EntryKind):
            raise ValueError("kind must be an EntryKind")
        encoded = _encode(_payload(payload))
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            context = self.get_context(session_id, context_id)
            sequence = self._connection.execute(
                "SELECT COALESCE(MAX(sequence), 0) + 1 FROM entries WHERE session_id = ?",
                (session_id,),
            ).fetchone()[0]
            created_at = _now()
            self._connection.execute(
                "INSERT INTO entries VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, sequence, context.context_id, kind.value, encoded, created_at),
            )
            if self._active_audit is not None:
                session = self.get_session(session_id)
                self._audit_event(
                    self._active_audit,
                    "llm_context",
                    {
                        "session_id": session_id,
                        "provider": session.provider_id,
                        "session_created_at": session.created_at,
                        "context_id": context.context_id,
                        "data": _payload(json.loads(_context_payload(context))),
                    },
                    _encode([session_id, context.context_id]),
                )
                self._audit_event(
                    self._active_audit,
                    f"llm_{kind.value}",
                    {
                        "session_id": session_id,
                        "context_id": context.context_id,
                        "entry_sequence": sequence,
                        "data": _payload(json.loads(encoded)),
                    },
                )
        return HistoryEntry(
            sequence, context.context_id, kind, _payload(json.loads(encoded)), created_at
        )

    def history(
        self, session_id: str, after_sequence: int = 0, limit: int = 100
    ) -> tuple[HistoryEntry, ...]:
        """Read observations in sequence order, using a bounded exclusive cursor."""
        _page(limit, after_sequence)
        self.get_session(session_id)
        rows = self._connection.execute(
            """SELECT * FROM entries WHERE session_id = ? AND sequence > ?
               ORDER BY sequence LIMIT ?""",
            (session_id, after_sequence, limit),
        )
        try:
            return tuple(
                HistoryEntry(
                    row["sequence"],
                    row["context_id"],
                    EntryKind(row["kind"]),
                    _payload(json.loads(row["payload"])),
                    row["created_at"],
                )
                for row in rows
            )
        except (ValueError, TypeError) as error:
            raise StoreError("invalid stored history entry") from error

    def delete_session(self, session_id: str) -> None:
        """Atomically delete a conversation and its snapshots and history."""
        with self._connection:
            cursor = self._connection.execute(
                "DELETE FROM sessions WHERE session_id = ?", (session_id,)
            )
            if cursor.rowcount == 0:
                raise KeyError(f"unknown session: {session_id}")
