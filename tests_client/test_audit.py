# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""The audit context aggregates the loaded project and pyGdbServer session state."""

import asyncio
from contextlib import closing
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
from typing import Any
from unittest.mock import Mock

import pytest

from silicore_dashboard.app import SilicoreDashboardApp
from silicore_audit import (
    Controllability,
    Review,
    TaskAssignment,
    Trust,
    project_threat_model,
    store,
)
from silicore_dashboard.audit import (
    MAX_SVD_PERIPHERALS,
    AuditContext,
    AuditContextManager,
    AuditObservation,
    ProjectContext,
)
from silicore_dashboard.llm.rendering import describe_audit
from silicore_dashboard.audit_report import make_report, write_report
from silicore_dashboard import evaluation_report
from silicore_dashboard.llm.confidentiality import Redactor
from silicore_dashboard.llm.project.details import MAX_PROJECT_DETAILS_BYTES, project_details
from silicore_dashboard.llm.contracts import ContextFact, MemoryMapContext, TargetContext, ToolCall
from silicore_dashboard.llm.controller import AgentController, AgentSettings
from silicore_dashboard.llm.provider import TextDelta, ToolResults, TurnFinished
from silicore_dashboard.llm.scripted import ScriptedProvider
from silicore_dashboard.llm.store import ContextStore
from silicore_dashboard.project import LoadedProject, ProjectArtifact
from silicore_dashboard.project_sources import SourceRoot, SourceWorkspace
from silicore_dashboard.project_threat import project_threat_command
from silicore_dashboard.projects import Projects, current_threat_model, select_threat_model
from silicore_dashboard.rpc import RpcError
from pyGdbToolkit.shared.rtos import DEFAULT_PROJECT_REGISTRY, ProjectComponent
from test_llm_agent_cli import Recorder, TrackedProvider, _answer, _calls, _context

NOW = "2026-01-01T00:00:00+00:00"
PROJECT = b"""
name = 'demo'
version = 'v1'
[kernel]
scm.git.uri = 'https://github.com/camelot-os/sentry-kernel.git'
scm.git.revision = 'v0.4.8'
[runtime]
[application.hello]
provides = ['hello.elf']
"""
RTOS = {"schema_version": 1, "selected_rtos": "camelot", "loaded": True, "task_list": None}
SVD = {
    "loaded": True,
    "device": "STM32U5A5",
    "peripherals": [
        {"name": "GPIOA", "description": "port", "base_address": 0x42020000, "registers": [{}]},
        {"name": "RCC", "base_address": 0x46020C00, "registers": [{}, {}]},
    ],
}
SERVER = {"ready": True, "ocd": {"executable": "openocd"}, "gdb": {"interpreter": "mi3"}}


async def _select_product(
    app: SilicoreDashboardApp, database: Path, *, create: bool = False
) -> None:
    projects = Projects(database.parent.parent)
    if create:
        context = app._audit.project or ProjectContext.from_loaded(_loaded(database.parent), NOW)
        saved = projects.create(database.parent.name, "v1", context)
    else:
        saved = projects.load(database.parent.name)
    assert saved.database == database
    app._projects = projects
    app._saved_project = saved
    await app._product.select_project(saved)
    app._audit.product_coverage = None
    app._audit.product_tools = None


@pytest.mark.parametrize("action", ["create", "open", "close"])
def test_standalone_product_commands_are_rejected(tmp_path: Path, action: str) -> None:
    from silicore_audit import AuditProject

    app = SilicoreDashboardApp("ws://127.0.0.1:1")
    app._append_output = Mock()
    old = tmp_path / "old.sqlite"
    if action == "open":
        store.create(old, AuditProject("old", "v1"))
    original = old.read_bytes() if old.exists() else None
    command = {
        "create": f'create "{old}" name v1',
        "open": f'open "{old}"',
        "close": "close",
    }[action]

    async def run() -> None:
        with pytest.raises(ValueError, match="project create or project select"):
            await app._execute_audit_command(f"audit product {command}")
        assert app._product.path is None
        await _select_product(app, tmp_path / "device" / "project.sqlite", create=True)
        with pytest.raises(ValueError, match="project create or project select"):
            await app._execute_audit_command(f"audit product {command}")
        assert app._product.path == tmp_path / "device" / "project.sqlite"

    asyncio.run(run())
    assert (old.read_bytes() if old.exists() else None) == original


def test_rtos_threat_assumptions_distinguish_components_and_control() -> None:
    """Keep kernel trust separate from the compromised application scenario."""
    project = DEFAULT_PROJECT_REGISTRY.describe(
        "camelot", PROJECT + b"\n[application.sample_c_app]\nprovides = ['sample-c-app.elf']\n"
    )
    model = project_threat_model(
        "camelot-apps",
        "Compromised applications",
        "camelot",
        project,
        compromised_applications=True,
    )
    components = {component.name: component for component in model.components}
    assert components["kernel"].trust == Trust.TRUSTED
    assert components["kernel"].controllability == Controllability.UNKNOWN
    assert components["hello"].trust == Trust.UNTRUSTED
    assert components["hello"].controllability == Controllability.CONTROLLED
    assert components["sample_c_app"].controllability == Controllability.CONTROLLED
    assert components["runtime"].trust == Trust.UNKNOWN
    assert components["runtime"].controllability == Controllability.UNKNOWN

    zephyr = DEFAULT_PROJECT_REGISTRY.describe(
        "zephyr",
        b"version: '0.1.0'\ncmake:\n"
        b"  application: {source-dir: /workspace/app}\n"
        b"  board: {name: board}\n"
        b"  zephyr: {version: '4.1', zephyr-base: /workspace/zephyr}\n",
    )
    other = project_threat_model("zephyr", "Zephyr", "zephyr", zephyr)
    assert [(item.kind, item.trust) for item in other.components] == [
        ("application", Trust.UNKNOWN),
        ("kernel", Trust.TRUSTED),
    ]
    assert all(item.controllability == Controllability.UNKNOWN for item in other.components)
    with pytest.raises(ValueError, match="Unsupported RTOS"):
        project_threat_model("unknown", "Unknown", "unknown", project)


def test_threat_models_are_versioned_in_existing_product_journal(tmp_path: Path) -> None:
    """Append revisions without overwriting history or accepting stale writes."""
    from silicore_audit import AuditProject

    path = tmp_path / "product.sqlite"
    store.create(path, AuditProject("device", "v1"))
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DROP TABLE threat_models")
    assert store.load_threat_models(path) == ()
    project = DEFAULT_PROJECT_REGISTRY.describe("camelot", PROJECT)
    first = project_threat_model("apps", "Initial", "camelot", project)
    store.save_threat_model(path, first, 0)
    second = replace(first, version=2, name="Revised")
    store.save_threat_model(path, second, 1)
    assert store.load_threat_models(path) == (first, second)
    assert store.load(path) == AuditProject("device", "v1")
    with pytest.raises(ValueError, match="changed"):
        store.save_threat_model(path, second, 1)
    with pytest.raises(ValueError, match="follow"):
        store.save_threat_model(path, replace(second, version=4), 2)
    assert store.load_threat_models(path) == (first, second)


def test_threat_model_rejects_tampered_journal_key(tmp_path: Path) -> None:
    """Do not silently rebind a saved assumption to another revision."""
    from silicore_audit import AuditProject

    path = tmp_path / "product.sqlite"
    store.create(path, AuditProject("device", "v1"))
    project = DEFAULT_PROJECT_REGISTRY.describe("camelot", PROJECT)
    store.save_threat_model(path, project_threat_model("apps", "Initial", "camelot", project), 0)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE threat_models SET version = 2")
    with pytest.raises(ValueError, match="does not match"):
        store.load_threat_models(path)
    with pytest.raises(ValueError, match="does not match"):
        store.save_threat_model(path, project_threat_model("other", "Other", "camelot", project), 0)


def test_legacy_threat_model_without_task_or_declaration_fields(tmp_path: Path) -> None:
    """Reopen model revisions saved before task and declaration provenance existed."""
    from silicore_audit import AuditProject

    path = tmp_path / "product.sqlite"
    store.create(path, AuditProject("device", "v1"))
    description = DEFAULT_PROJECT_REGISTRY.describe("camelot", PROJECT)
    original = project_threat_model("legacy", "Legacy", "camelot", description)
    payload = asdict(original)
    for key in ("tasks", "declaration_name", "declaration_sha256"):
        del payload[key]
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "INSERT INTO threat_models VALUES (?, ?, ?)",
            (original.model_id, original.version, json.dumps(payload)),
        )
    assert store.load_threat_models(path) == (original,)


def test_dashboard_threat_models_preserve_task_assumptions_and_history(tmp_path: Path) -> None:
    """Configure a Camelot model offline and reopen its exact historical revisions."""
    root = tmp_path / "sample project"
    root.mkdir()
    project = PROJECT + b"\n[application.sample_c_app]\nprovides = ['sample-c-app.elf']\n"
    (root / "project.toml").write_bytes(project)
    path = tmp_path / "audit" / "project.sqlite"
    app = SilicoreDashboardApp("ws://127.0.0.1:1")
    app._append_output = Mock()

    async def run() -> None:
        execute = app._execute_audit_command
        await _select_product(app, path, create=True)
        await execute(
            f'audit product threat create apps "Compromised apps" camelot "{root}" '
            "--compromised-applications"
        )
        await execute("audit product threat bind-task apps 1 hello-task hello")
        await execute("audit product threat show apps 2")
        displayed = json.loads(app._append_output.call_args.args[0])
        assert displayed["model"]["declaration_sha256"] == hashlib.sha256(project).hexdigest()
        assert displayed["task_assumptions"] == [
            {
                "task": "hello-task",
                "application": "hello",
                "trust": "untrusted",
                "controllability": "controlled",
                "basis": "auditor-declared assignment; not verified",
            }
        ]
        with pytest.raises(ValueError, match="declared application"):
            await execute("audit product threat bind-task apps 2 idle kernel")
        with pytest.raises(ValueError, match="changed"):
            await execute("audit product threat set apps 1 application hello trusted unknown")
        await execute("audit product threat set apps 2 application hello trusted unknown")
        await execute("audit product threat show apps 3")
        assert json.loads(app._append_output.call_args.args[0])["task_assumptions"][0]["trust"] == (
            "trusted"
        )
        await execute("audit product threat duplicate apps 2 copy Copy")
        await execute("audit product threat unbind-task apps 3 hello-task")
        with pytest.raises(ValueError, match="unknown task"):
            await execute("audit product threat unbind-task apps 4 hello-task")
        await _select_product(app, path)
        await execute("audit product threat show apps 2")
        assert json.loads(app._append_output.call_args.args[0])["task_assumptions"][0]["trust"] == (
            "untrusted"
        )
        await execute("audit product threat list")
        items = json.loads(app._append_output.call_args.args[0])
        assert [(item["id"], item["version"]) for item in items] == [
            ("apps", 1),
            ("apps", 2),
            ("apps", 3),
            ("apps", 4),
            ("copy", 1),
        ]
        document = tmp_path / "policy.txt"
        document.write_text("policy")
        other = SilicoreDashboardApp("ws://127.0.0.1:1")
        other._append_output = Mock()
        await _select_product(other, path)
        await other._execute_audit_command(f'audit product attach document controller "{document}"')
        with pytest.raises(ValueError, match="product changed"):
            await execute("audit product threat unbind-task copy 1 hello-task")

    asyncio.run(run())


def _responses() -> dict[str, Any]:
    return {
        "rtos.status": RTOS,
        "target.status": {"state": "stopped", "core": 0},
        "target.cores": {"cores": [{"id": 0}, {"id": 1}]},
        "svd.peripherals": SVD,
        "server.status": SERVER,
        "target.context": {
            "schema_version": 1,
            "mcu": {"value": "Example SoC", "source": "toolkit-discovery"},
            "core": {"value": "Cortex-M33", "source": "debug-server"},
            "svd_file": {"value": "/srv/device.svd", "source": "svd"},
            "svd_file_sha256": {"value": "a" * 64, "source": "svd-file-at-capture"},
        },
    }


class FakeRpc:
    """Answer audit status requests from a scripted table, recording them."""

    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.requests: list[tuple[str, dict[str, Any] | None, float]] = []

    async def request(
        self, method: str, params: dict[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        """Return the scripted result or raise the scripted exception."""
        self.requests.append((method, params, timeout))
        result = self.responses[method]
        if isinstance(result, BaseException):
            raise result
        return result


def _loaded(root: Path) -> LoadedProject:
    return LoadedProject(
        "camelot",
        root,
        "/srv/stage/demo",
        (ProjectArtifact("project.toml", len(PROJECT), "ab" * 32),),
        DEFAULT_PROJECT_REGISTRY.describe("camelot", PROJECT),
        {"loaded": True},
    )


def test_evaluation_report_freezes_and_reloads_project_and_audit(tmp_path: Path) -> None:
    saved = Projects(tmp_path).create(
        "sample", "0.1", ProjectContext.from_loaded(_loaded(tmp_path), NOW)
    )
    model = project_threat_model(
        "scenario",
        "Compromised application",
        "camelot",
        DEFAULT_PROJECT_REGISTRY.describe("camelot", PROJECT),
        compromised_applications=True,
    )
    store.save_threat_model(saved.database, model, 0)
    select_threat_model(saved, "scenario")
    llm = {
        "provider": "test-provider",
        "model": "test-model",
        "version": "v1",
        "model_source": "Provider configuration",
        "version_source": "Auditor declaration",
    }
    with ContextStore(saved.database, require_existing=True) as journal:
        responses = _responses()
        responses["svd.peripherals"] = {"loaded": False}
        audit_id = journal.start_audit(
            "Review", _refresh(AuditContextManager(clock=lambda: NOW), responses).to_json()
        )
        first = evaluation_report.prepare(saved, audit_id, journal.audit_writer)
        snapshot_id = first["snapshot_id"]
        assert isinstance(snapshot_id, str)
        frozen_events = evaluation_report.snapshot_details(
            saved, snapshot_id, audit_id, "audit_events", 0, 1
        )
        assert frozen_events["total"] == 1
        with pytest.raises(ValueError, match="different audit"):
            evaluation_report.snapshot_details(saved, snapshot_id, "other", "identity", 0, 1)
        journal.record_audit("gap", {"reason": "after snapshot"})
        result = evaluation_report.generate(
            saved,
            snapshot_id,
            "0.1",
            audit_id,
            journal.audit_writer,
            llm,
            "Declared project demo.",
            ("project", "threat_model"),
            "The project declares a kernel and an application.",
            "The model assumes application hello is attacker-controlled.",
        )
        second = evaluation_report.prepare(saved, audit_id, journal.audit_writer)
        second_id = second["snapshot_id"]
        assert isinstance(second_id, str)
        evaluation_report.generate(saved, second_id, "0.2", audit_id, journal.audit_writer, llm)
        with pytest.raises(ValueError, match="already exists"):
            evaluation_report.generate(
                saved, snapshot_id, "0.1", audit_id, journal.audit_writer, llm
            )
        with pytest.raises(ValueError, match="different audit"):
            evaluation_report.generate(
                saved, snapshot_id, "0.3", "another-audit", journal.audit_writer, llm
            )
        with pytest.raises(ValueError, match="source references"):
            evaluation_report.generate(
                saved, snapshot_id, "0.3", audit_id, journal.audit_writer, llm, "No references"
            )
        with pytest.raises(ValueError, match="no longer attached"):
            evaluation_report.generate(saved, snapshot_id, "0.3", audit_id, "wrong-writer", llm)
        assert not (saved.directory / "reports" / "report-0.3").exists()
        with pytest.raises(ValueError, match="no longer attached"):
            evaluation_report.prepare(saved, audit_id, "wrong-writer")
        metadata, events = journal.read_audit(audit_id)
        assert [event["kind"] for event in events] == [
            "snapshot",
            "report_snapshot",
            "gap",
            "report_generated",
            "report_snapshot",
            "report_generated",
        ]
        write_report(
            tmp_path / "audit.json",
            make_report(metadata, [events[0], events[1], events[3]], Redactor()),
        )
        journal.stop_audit({"stage": "final"})

    pdf = Path(str(result["pdf_path"]))
    manifest = json.loads(Path(str(result["manifest_path"])).read_text())
    assert pdf.read_bytes().startswith(b"%PDF-")
    assert pdf.stat().st_mode & 0o777 == 0o600
    assert manifest["snapshot"]["project"]["version"] == "v1"
    assert manifest["snapshot"]["product"]["version"] == "0.1"
    assert manifest["snapshot"]["audit"]["last_sequence"] == 1
    assert manifest["narrative"]["sources"] == ["project", "threat_model"]
    assert manifest["snapshot"]["selected_threat_model"]["components"][-1]["trust"] == "untrusted"
    first_page = evaluation_report.context(saved, "0.1", "audit_events", 0, 5)
    second_page = evaluation_report.context(saved, "0.2", "audit_events", 0, 5)
    assert first_page["total"] == 1
    assert second_page["total"] == 4
    threat_page = evaluation_report.context(saved, "0.1", "threat_components", 0, 1)
    assert threat_page["total"] == len(model.components)
    assert threat_page["has_more"] is True
    assert (
        evaluation_report.context(saved, "0.1", "identity", 0, 5)["items"][0]["narrative"][
            "introduction"
        ]
        == "Declared project demo."
    )
    assert "Historical snapshot" in str(first_page["limitation"])
    if shutil.which("pdftotext"):
        text = subprocess.run(
            ["pdftotext", str(pdf), "-"], check=True, capture_output=True, text=True
        ).stdout
        assert "1. Assessment context" in text
        assert "2. Product and threat model" in text
        assert "Prepared with LLM assistance" in text
        assert "test-model" in text and "test-provider" in text
        assert "LLM-proposed description" not in text
        assert "v1" in text and "0.1" in text
        assert "3. Assessment activities" in text
        assert "Compromised application" in text
        assert "untrusted" in text and "controlled" in text


def test_report_tools_generate_and_reload_after_audit_closes(tmp_path: Path) -> None:
    from silicore_dashboard.llm.approval import ApprovalRequest, ApprovalResponse
    from silicore_dashboard.llm.gateway import GatewayError, ToolGateway
    from silicore_dashboard.llm.policy import ProtectionPolicy
    from test_llm_gateway import RecordingRequester, _context, _plan

    saved = Projects(tmp_path).create(
        "sample", "0.1", ProjectContext.from_loaded(_loaded(tmp_path), NOW)
    )
    with ContextStore(saved.database, require_existing=True) as journal:
        journal.start_audit("Review", {})
        approved = False

        async def approve(request: ApprovalRequest) -> ApprovalResponse:
            return request.respond(approved=approved)

        gateway = ToolGateway(
            RecordingRequester(),
            ProtectionPolicy(),
            approver=approve,
            saved_project=saved,
            store=journal,
            product_tools=lambda _name, _arguments: {},
            project_current=lambda: True,
            report_provider="test-provider",
            report_model="test-model",
        )

        async def run() -> None:
            nonlocal approved
            prepare = _plan(ToolCall("p", "report_prepare", {}))
            with pytest.raises(GatewayError):
                await gateway.execute(prepare, _context())
            approved = True
            (result,) = await gateway.execute(prepare, _context())
            assert not result.is_error
            snapshot_id = json.loads(result.content)["result"]["snapshot_id"]
            inspect = _plan(
                ToolCall(
                    "s", "report_snapshot", {"snapshot_id": snapshot_id, "section": "identity"}
                )
            )
            (result,) = await gateway.execute(inspect, _context())
            assert not result.is_error
            assert json.loads(result.content)["result"]["snapshot_id"] == snapshot_id
            mismatch = _plan(
                ToolCall(
                    "bad",
                    "report_generate",
                    {
                        "snapshot_id": snapshot_id,
                        "version": "0.1",
                        "model_version": "v1",
                        "model_reference": "different-model",
                    },
                )
            )
            (result,) = await gateway.execute(mismatch, _context())
            assert result.is_error
            assert "does not match" in result.content
            generate = _plan(
                ToolCall(
                    "g",
                    "report_generate",
                    {"snapshot_id": snapshot_id, "version": "0.1", "model_version": "v1"},
                )
            )
            (result,) = await gateway.execute(generate, _context())
            assert not result.is_error
            assert Path(json.loads(result.content)["result"]["pdf_path"]).is_file()
            journal.stop_audit({})
            reload = _plan(
                ToolCall("r", "report_context", {"version": "0.1", "section": "identity"})
            )
            (result,) = await gateway.execute(reload, _context())
            assert not result.is_error
            restored = json.loads(result.content)["result"]
            assert restored["snapshot_id"] == snapshot_id
            assert restored["items"][0]["narrative"]["llm"]["model"] == "test-model"
            assert restored["items"][0]["narrative"]["llm"]["version"] == "v1"

        asyncio.run(run())


def test_report_target_details_record_soc_and_svd_file_hash(tmp_path: Path) -> None:
    saved = Projects(tmp_path).create(
        "sample", "0.1", ProjectContext.from_loaded(_loaded(tmp_path), NOW)
    )
    responses = _responses()
    responses["target.cores"] = {
        "cores": [{"id": 0, "name": "Cortex-M33", "identity_source": "debug-server"}]
    }
    responses["svd.peripherals"] = {"loaded": True, "device": "Example", "peripherals": []}
    snapshot = asyncio.run(
        AuditContextManager(clock=lambda: NOW).refresh(FakeRpc(responses), detailed_svd=True)
    )
    with ContextStore(saved.database, require_existing=True) as journal:
        audit_id = journal.start_audit("Review", snapshot.to_json())
        prepared = evaluation_report.prepare(saved, audit_id, journal.audit_writer)
        snapshot_id = str(prepared["snapshot_id"])
        target = evaluation_report.snapshot_details(saved, snapshot_id, audit_id, "target", 0, 5)
        identity = target["items"][0]["target_identity"]
        assert identity["mcu"]["value"] == "Example SoC"
        assert identity["svd_file"]["value"] == "/srv/device.svd"
        assert identity["svd_file_sha256"]["value"] == "a" * 64
        llm = {
            "provider": "test-provider",
            "model": "test-model",
            "version": "v1",
            "model_source": "Provider configuration",
            "version_source": "Auditor declaration",
        }
        result = evaluation_report.generate(
            saved, snapshot_id, "0.1", audit_id, journal.audit_writer, llm
        )
    if shutil.which("pdftotext"):
        text = subprocess.run(
            ["pdftotext", str(result["pdf_path"]), "-"], check=True, capture_output=True, text=True
        ).stdout
        assert "Cortex-M33" in text
        assert "Example SoC" in text
        assert "/srv/device.svd" in text
        assert "a" * 64 in text.replace("\n", "")
        assert "file at capture time" in " ".join(text.split())
        assert any(
            "1.3 Hardware and debug environment" in page and "SVD file SHA-256" in page
            for page in text.split("\f")
        )


def test_report_target_uses_later_historical_context_without_inventing_digest() -> None:
    snapshot = {
        "audit": {
            "events": [
                {"sequence": 1, "kind": "snapshot", "payload": {"data": {"captured_at": NOW}}},
                {
                    "sequence": 2,
                    "kind": "llm_context",
                    "created_at": NOW,
                    "payload": {
                        "data": {
                            "mcu": {"value": "Example", "source": "svd"},
                            "svd_file": {"value": "/srv/example.svd", "source": "svd"},
                        }
                    },
                },
            ]
        }
    }
    target = evaluation_report._target(snapshot)
    identity = target["target_identity"]
    assert identity["sequence"] == 2
    assert identity["mcu"]["source"] == "svd"
    assert evaluation_report._target_fact(identity, "svd_file_sha256") == "Not recorded"
    snapshot["audit"]["events"][1]["payload"]["data"]["svd_file_sha256"] = {
        "value": "a" * 64,
        "source": "svd-file-at-capture",
    }
    identity = evaluation_report._target(snapshot)["target_identity"]
    assert "a" * 64 in evaluation_report._target_fact(identity, "svd_file_sha256")


def _refresh(manager: AuditContextManager, responses: dict[str, Any]) -> AuditContext:
    return asyncio.run(manager.refresh(FakeRpc(responses)))


def test_offline_product_review_replay_and_supersession(tmp_path: Path) -> None:
    """Require a current reference and invalidate decisions across revisions."""
    app = SilicoreDashboardApp("ws://127.0.0.1:1")
    app._append_output = Mock()
    db = tmp_path / "release" / "project.sqlite"
    report = tmp_path / "release.json"
    policy = tmp_path / "policy.txt"
    policy.write_text("draft")

    async def run() -> None:
        await _select_product(app, db, create=True)
        with pytest.raises(ValueError, match="overwrite"):
            app._check_audit_path(db)
        await app.execute_command(f'audit product attach document controller "{policy}"')
        initial = store.load(db)
        with pytest.raises(ValueError, match="current evidence"):
            initial.append(Review("build", "satisfied", 1, "reviewer", "incorrect type"))
        await app.execute_command("audit product review update not_satisfied 1 user draft")
        assert store.load(db).coverage()["not_satisfied"] == 1
        with pytest.raises(ValueError, match="product changed"):
            store.record(db, initial, Review("update", "satisfied", 1, "user", "concurrent"))
        await app.execute_command("audit product share on")
        assert app._audit.product_coverage == store.load(db).coverage()
        policy.write_text("approved")
        await app.execute_command(f'audit product attach document controller "{policy}"')
        assert app._audit.product_coverage is None
        await _select_product(app, db)
        await app.execute_command(f'audit product report "{report}"')
        with pytest.raises(FileExistsError):
            await app._execute_audit_command(f'audit product report "{report}"')
        with pytest.raises(ValueError, match="current evidence"):
            await app._execute_audit_command("audit product review update satisfied 1 user old")

    asyncio.run(run())
    data = json.loads(report.read_text())
    assert data["coverage"]["stale"] == 1 and data["findings"] == []
    assert data["history"][1]["action"]["rationale"] == "draft"
    assert next(a for a in data["assessments"] if a["requirement"] == "update")["candidates"] == [3]


def test_product_observations_preserve_evidence_and_decisions(tmp_path: Path) -> None:
    """Keep findings independent of verdicts and bound to their historical inputs."""
    app = SilicoreDashboardApp("ws://127.0.0.1:1")
    app._append_output = Mock()
    db = tmp_path / "observations" / "project.sqlite"
    policy = tmp_path / "procedure.txt"
    policy.write_text("version one")
    note = 'audit product note update 1 reviewer probable medium high "No owner" delay draft fix'

    async def run() -> None:
        execute = app._execute_audit_command
        await _select_product(app, db, create=True)
        await execute(f'audit product attach document controller "{policy}"')
        await execute("audit product review update not_satisfied 1 reviewer incomplete")
        with pytest.raises(ValueError, match="confidence"):
            await execute(note.replace("high", "invalid"))
        await execute(note)
        await _select_product(app, db)
        before = store.load(db)
        assert before.coverage()["not_satisfied"] == 1
        assert before.findings()[0]["id"] == 3
        await execute("audit product summary")
        summary = json.loads(app._append_output.call_args.args[0])
        assert summary["confirmed_by_reviewer"] == 0 and summary["current_observations"] == 1
        policy.write_text("version two")
        await execute(f'audit product attach document controller "{policy}"')
        with pytest.raises(ValueError, match="current evidence"):
            await execute(note)
        await execute("audit product observation 3")
        detail = json.loads(app._append_output.call_args.args[0])
        assert detail["observation"]["stale"] is True
        assert detail["evidence"]["action"]["artifacts"][0]["sha256"] == (
            before.records[0].action.artifacts[0].sha256
        )
        await execute("audit product summary")
        assert json.loads(app._append_output.call_args.args[0])["current_observations"] == 0

    asyncio.run(run())


def test_product_multi_evidence_findings_replay_export_and_drafts(tmp_path: Path) -> None:
    """Keep cross-category corroboration without allowing stale or non-evidence IDs."""
    from silicore_dashboard.product_audit import _tools

    app = SilicoreDashboardApp("ws://127.0.0.1:1")
    app._append_output = Mock()
    db = tmp_path / "product" / "project.sqlite"
    document = tmp_path / "input.txt"
    document.write_text("input/check/operation reference")
    result = tmp_path / "test.txt"
    result.write_text("bounded offline test")
    report = tmp_path / "report.json"

    async def run() -> None:
        execute = app._execute_audit_command
        await _select_product(app, db, create=True)
        await execute(f'audit product attach document app "{document}"')
        await execute(f'audit product attach test app "{result}"')
        note = "audit product note memory {} reviewer probable high medium path impact limits fix"
        for ids in ("1,1", "1,99", "1,2,2"):
            with pytest.raises(ValueError):
                await execute(note.format(ids))
        await execute(note.format("1,2"))
        await _select_product(app, db)
        await execute("audit product observation 3")
        detail = json.loads(app._append_output.call_args.args[0])
        assert detail["supporting_evidence"]["2"]["action"]["kind"] == "test"
        project = store.load(db)
        query = _tools(project)
        proposal = {
            "requirement": "memory",
            "evidence_id": 1,
            "supporting_evidence_ids": ["2"],
            "confidence": "medium",
            "rationale": "path",
            "proposal": "review",
        }
        assert query("audit_propose", proposal)["status"] == "pending_human_review"
        with pytest.raises(ValueError, match="supporting evidence"):
            query("audit_propose", {**proposal, "supporting_evidence_ids": ["3"]})
        shared = query("audit_observation", {"record_id": 3})
        assert [item["id"] for item in shared["evidence"]] == [1, 2]
        assert "reviewer" not in shared["observation"]
        await execute(f'audit product report "{report}"')
        assert json.loads(report.read_text())["security_findings"][0][
            "supporting_evidence_ids"
        ] == [2]
        await execute(f'audit product attach test app "{result}"')
        with pytest.raises(ValueError, match="current supporting"):
            await execute(note.format("1,2"))
        assert _tools(store.load(db))("audit_observation", {"record_id": 3})["observation"]["stale"]

    asyncio.run(run())


def test_product_project_and_target_attachments(tmp_path: Path) -> None:
    """Collect only declared project metadata and status RPCs, not source content."""
    app = SilicoreDashboardApp("ws://127.0.0.1:1")
    app._append_output = Mock()
    (tmp_path / "output/src/kernel").mkdir(parents=True)
    (tmp_path / "project.toml").write_bytes(PROJECT)
    app._audit.set_project(_loaded(tmp_path))
    rpc = FakeRpc(_responses())
    app.client = rpc
    db = tmp_path / "audit" / "project.sqlite"

    async def run() -> None:
        await _select_product(app, db, create=True)
        await app._execute_audit_command(f'audit product attach manifest camelot "{tmp_path}"')
        await app._execute_audit_command("audit product attach project")
        await app._execute_audit_command("audit product attach sources")
        assert not rpc.requests
        await app._execute_audit_command("audit product attach target development")

    asyncio.run(run())
    assert {method for method, _, _ in rpc.requests} == set(_responses()) - {"target.context"}
    project = store.load(db)
    assert project.coverage()["review_required"] == 9
    assert str(tmp_path) not in json.dumps(project.report())


def test_refresh_gathers_every_part_with_its_provenance(tmp_path: Path) -> None:
    """Available parts carry their data and the server method they came from."""
    (tmp_path / "output/src/kernel").mkdir(parents=True)
    manager = AuditContextManager(timeout=5, clock=lambda: NOW)
    project = manager.set_project(_loaded(tmp_path))
    rpc = FakeRpc(_responses())

    audit = asyncio.run(manager.refresh(rpc))

    assert manager.latest is audit and manager.project is project
    assert audit.unavailable == ()
    assert {method for method, _, _ in rpc.requests} == set(_responses()) - {"target.context"}
    assert all(timeout == 10 for _, _, timeout in rpc.requests)
    assert dict((method, params) for method, params, _ in rpc.requests)["rtos.status"] == {
        "timeout": 5
    }
    assert audit.rtos == AuditObservation("pyGdbServer rtos.status", RTOS)
    assert audit.svd.data == {
        "device": "STM32U5A5",
        "peripheral_count": 2,
        "truncated": False,
        "peripherals": [
            {"name": "GPIOA", "base_address": 0x42020000, "registers": 1},
            {"name": "RCC", "base_address": 0x46020C00, "registers": 2},
        ],
    }
    document = json.loads(json.dumps(audit.to_json(), allow_nan=False))
    assert document["schema_version"] == 1 and document["captured_at"] == NOW
    assert document["server"] == {"source": "pyGdbServer server.status", "data": SERVER}
    assert document["project"]["local_root"] == str(tmp_path)
    assert document["project"]["name"] == "demo"
    assert document["project"]["artifacts"] == [
        {"path": "project.toml", "size": len(PROJECT), "sha256": "ab" * 32}
    ]
    kernel, runtime, hello = document["project"]["components"]
    assert kernel["sources"] == "output/src/kernel"
    assert runtime["sources"] is None and hello["sources"] is None
    assert hello["executables"] == ["output/build/camelot_private/hello.elf"]


@pytest.mark.parametrize(
    ("part", "method", "failure", "reason"),
    [
        ("rtos", "rtos.status", RpcError(-32601, "Method not found"), "Method not found"),
        ("execution", "target.status", ConnectionError("Not connected"), "Not connected"),
        ("cores", "target.cores", TimeoutError(), "TimeoutError"),
        ("rtos", "rtos.status", {**RTOS, "schema_version": 2}, "unsupported schema"),
        ("server", "server.status", ["ready"], "did not return an object"),
        ("server", "server.status", {"ratio": float("nan")}, "not finite JSON"),
        ("svd", "svd.peripherals", {"loaded": False}, "use svd load"),
        ("svd", "svd.peripherals", {"loaded": True}, "no peripheral list"),
        ("svd", "svd.peripherals", {"loaded": True, "peripherals": [1]}, "malformed"),
    ],
)
def test_unobtainable_parts_are_explicitly_unavailable(
    part: str, method: str, failure: Any, reason: str
) -> None:
    """One failing source never hides the others nor becomes a plausible default."""
    responses = _responses()
    responses[method] = failure

    audit = _refresh(AuditContextManager(clock=lambda: NOW), responses)

    assert audit.unavailable == ("project", part)
    observation = getattr(audit, part)
    assert observation.data is None and reason in observation.unavailable_reason
    assert audit.to_json()[part] == {
        "source": f"pyGdbServer {method}",
        "unavailable_reason": observation.unavailable_reason,
    }
    assert audit.to_agent_json()[part] == audit.to_json()[part]
    assert audit.to_json()["project"] == {
        "unavailable_reason": "no project is loaded; use the project command"
    }


def test_svd_summary_is_bounded() -> None:
    """Large SVD devices are summarized up to a fixed number of peripherals."""
    responses = _responses()
    responses["svd.peripherals"] = {
        "loaded": True,
        "device": "big",
        "peripherals": [
            {"name": f"P{index}", "base_address": index, "registers": None}
            for index in range(MAX_SVD_PERIPHERALS + 1)
        ],
    }

    svd = _refresh(AuditContextManager(clock=lambda: NOW), responses).svd.data

    assert svd is not None
    assert svd["peripheral_count"] == MAX_SVD_PERIPHERALS + 1 and svd["truncated"] is True
    assert isinstance(svd["peripherals"], list)
    assert len(svd["peripherals"]) == MAX_SVD_PERIPHERALS
    assert svd["peripherals"][0] == {"name": "P0", "base_address": 0, "registers": 0}


def test_agent_project_summary_omits_large_details_without_changing_audit(tmp_path: Path) -> None:
    manager = AuditContextManager(clock=lambda: NOW)
    project = manager.set_project(_loaded(tmp_path))
    components = tuple(
        ProjectComponent(
            name=f"component-{index}",
            kind="application",
            sources=f"source/{index}" if index < 2 else None,
            executables=(f"bin/{index}.elf",),
        )
        for index in range(100)
    )
    project = replace(
        project,
        description=replace(project.description, components=components),
        artifacts=tuple(
            ProjectArtifact(f"bin/{index}.elf", 1024, "ab" * 32) for index in range(75)
        ),
    )
    audit = replace(_refresh(manager, _responses()), project=project)
    full = audit.to_json()
    compact = audit.to_agent_json()

    assert compact["project"] == {
        "rtos": "camelot",
        "name": "demo",
        "version": "v1",
        "components_with_local_sources": 2,
        "declared_executables": 100,
        "transferred_declared_executables": 75,
        "source_layout": "project",
    }
    assert len(json.dumps(compact["project"])) < len(json.dumps(full["project"])) // 20
    assert audit.to_json() == full
    assert len(full["project"]["components"]) == 100
    assert len(full["project"]["artifacts"]) == 75


def test_agent_project_summary_preserves_unknown_identity_and_workspace_layout(
    tmp_path: Path,
) -> None:
    manager = AuditContextManager(clock=lambda: NOW)
    project = manager.set_project(_loaded(tmp_path))
    workspace = SourceWorkspace(tmp_path, 1, 2, (SourceRoot("application", "src", 1, 3),), ())
    project = replace(
        project,
        description=replace(project.description, name=None, version=None),
        source_workspace=workspace,
    )

    summary = replace(_refresh(manager, _responses()), project=project).to_agent_json()["project"]

    assert summary["name"] is None and summary["version"] is None
    assert summary["source_layout"] == "workspace"
    assert "source_access" not in summary


def test_agent_project_details_are_paginated_and_preserve_local_metadata(tmp_path: Path) -> None:
    project = ProjectContext.from_loaded(_loaded(tmp_path), NOW)
    workspace = SourceWorkspace(
        tmp_path,
        1,
        2,
        (SourceRoot("application", "src", 1, 3), SourceRoot("zephyr", "kernel", 1, 4)),
        (("build_info.yml", "ab" * 32),),
    )
    project = replace(project, source_workspace=workspace)
    first = project_details(project, "components", 0, 1)
    second = project_details(project, "components", 1, 1)
    assert first["total"] == 3 and first["has_more"] is True
    assert second["offset"] == 1 and second["items"] == [
        project.description.components[1].to_dict()
    ]
    assert project_details(project, "components", 100, 1)["has_more"] is False
    assert project_details(project, "artifacts", 0, 5)["items"] == project.to_json()["artifacts"]
    assert project_details(project, "source_roots", 1, 1)["items"] == [
        {"alias": "zephyr", "directory": "kernel"}
    ]
    assert project_details(project, "source_metadata", 0, 1)["items"] == [
        {"name": "build_info.yml", "sha256": "ab" * 32}
    ]
    assert project_details(project, "identity", 0, 1)["items"][0]["source_workspace"] == str(
        tmp_path
    )
    no_workspace = project_details(replace(project, source_workspace=None), "source_roots", 0, 5)
    assert "unavailable_reason" in no_workspace and "items" not in no_workspace


def test_project_threat_selection_tracks_latest_and_survives_reload(tmp_path: Path) -> None:
    project = ProjectContext.from_loaded(_loaded(tmp_path), NOW)
    projects = Projects(tmp_path / "projects")
    saved = projects.create("demo", "1", project)
    assert current_threat_model(saved) is None
    app = SilicoreDashboardApp("ws://localhost")
    app._append_output = Mock()
    app._projects = projects

    async def exercise() -> None:
        with pytest.raises(ValueError, match="load a named project first"):
            await app._manage_project(["--show-threats-model"])
        await app._manage_project(["--load", "demo"])
        unavailable = json.loads(await app._manage_project(["--show-threats-model"]))
        assert unavailable["model"] is None
        assert "no threat model selected" in unavailable["unavailable_reason"]
        first = project_threat_model("apps", "Applications", "camelot", project.description)
        store.save_threat_model(saved.database, first, 0)
        other = replace(first, model_id="other", name="Alternative")
        store.save_threat_model(saved.database, other, 0)
        incompatible = replace(first, model_id="different-rtos", rtos="zephyr")
        store.save_threat_model(saved.database, incompatible, 0)
        selected = json.loads(await app._manage_project(["--select-threat-model", "apps"]))
        assert selected["model"]["version"] == 1
        second = replace(first, version=2, tasks=(TaskAssignment("task", "hello"),))
        store.save_threat_model(saved.database, second, 1)
        shown = json.loads(await app._manage_project(["--show-threats-model"]))
        assert shown["model"]["model_id"] == "apps"
        assert shown["model"]["version"] == 2
        assert shown["model"]["tasks"][0]["application"] == "hello"
        with pytest.raises(ValueError, match="unknown threat model"):
            await app._manage_project(["--select-threat-model", "missing"])
        with pytest.raises(ValueError, match="RTOS does not match"):
            await app._manage_project(["--select-threat-model", "different-rtos"])
        assert current_threat_model(projects.load("demo")) == second
        await app._manage_project(["--select-threat-model", "other"])
        assert current_threat_model(projects.load("demo")) == other

    asyncio.run(exercise())


def test_threat_selection_is_recorded_in_active_dossier(tmp_path: Path) -> None:
    project = ProjectContext.from_loaded(_loaded(tmp_path), NOW)
    projects = Projects(tmp_path / "projects")
    saved = projects.create("demo", "1", project)
    model = project_threat_model("apps", "Applications", "camelot", project.description)
    store.save_threat_model(saved.database, model, 0)
    app = SilicoreDashboardApp("ws://localhost")
    app._append_output = Mock()
    app._projects = projects

    async def exercise() -> None:
        await app._manage_project(["--load", "demo"])
        with ContextStore(tmp_path / "audit.sqlite") as journal:
            app._audit_journal = journal
            journal.start_audit("Review", {})
            await app._manage_project(["--select-threat-model", "apps"])
            _, events = journal.read_audit()
            results = [event["payload"] for event in events if event["kind"] == "manual_result"]
            selection = results[-1]["data"]["threat_model_selection"]
            assert results[-1]["outcome"] == "ok"
            assert selection["model"]["model_id"] == "apps"
            assert selection["model"]["version"] == 1

    asyncio.run(exercise())


def test_project_details_expose_current_threat_and_historical_elfs(tmp_path: Path) -> None:
    project = ProjectContext.from_loaded(_loaded(tmp_path), NOW)
    saved = Projects(tmp_path / "projects").create("demo", "1", project)
    no_model = project_details(project, "threat_model", 0, 5, saved_project=saved)
    assert "no threat model selected" in no_model["unavailable_reason"]
    first = project_threat_model("apps", "Applications", "camelot", project.description)
    store.save_threat_model(saved.database, first, 0)
    select_threat_model(saved, "apps")
    second = replace(first, version=2, tasks=(TaskAssignment("task", "hello"),))
    store.save_threat_model(saved.database, second, 1)

    summary = project_details(None, "identity", 0, 1, saved_project=saved)
    assert summary["items"][0]["dashboard_project"] == "demo"
    assert summary["items"][0]["rtos"] == "camelot"
    assert "Historical" in summary["limitation"]
    components = project_details(None, "components", 0, 10, saved_project=saved)
    assert "hello.elf" in json.dumps(components["items"])
    assert project_details(None, "artifacts", 0, 5, saved_project=saved)["items"] == (
        project.to_json()["artifacts"]
    )
    assert "unavailable_reason" in project_details(None, "source_roots", 0, 5, saved_project=saved)
    threat = project_details(None, "threat_model", 0, 5, saved_project=saved)
    first_page = project_details(None, "threat_components", 0, 1, saved_project=saved)
    next_page = project_details(None, "threat_components", 1, 1, saved_project=saved)
    tasks = project_details(None, "threat_tasks", 0, 1, saved_project=saved)
    for page in (threat, first_page, next_page, tasks):
        assert (page["model_id"], page["model_version"]) == ("apps", 2)
        assert "not verified" in page["limitation"]
        assert len(json.dumps({"result": page, "truncated": False}, ensure_ascii=True)) <= (
            MAX_PROJECT_DETAILS_BYTES
        )
    assert first_page["has_more"] is True
    assert tasks["items"] == [{"task": "task", "application": "hello"}]
    legacy = project_details(None, "threat_elements", 0, 5, saved_project=saved)
    assert legacy["items"] == []
    assert legacy["legacy_component_count"] == len(second.components)
    assert legacy["legacy_task_count"] == 1


def test_project_details_expose_read_only_threat_elements_and_catalogue(tmp_path: Path) -> None:
    """Relate independent assumptions to exact saved components and ELF declarations."""
    loaded = _loaded(tmp_path)
    elf_path = next(
        path
        for component in loaded.description.components
        for path in component.executables
        if path.endswith("hello.elf")
    )
    loaded = replace(
        loaded,
        artifacts=(*loaded.artifacts, ProjectArtifact(elf_path, 3, "cd" * 32)),
    )
    context = ProjectContext.from_loaded(loaded, NOW)
    projects = Projects(tmp_path / "projects")
    saved = projects.create("demo", "1", context)
    unavailable = project_details(None, "threat_elements", 0, 5, saved_project=saved)
    assert "no threat model selected" in unavailable["unavailable_reason"]
    empty_catalogue = project_details(None, "threat_models", 0, 5, saved_project=saved)
    assert empty_catalogue["items"] == [] and empty_catalogue["selected_model_id"] is None
    project_threat_command(saved, ["create", "unselected", "Unselected"])
    unselected = project_details(None, "threat_model", 0, 5, "unselected", saved_project=saved)
    assert unselected["selected"] is False and unselected["selected_model_id"] is None
    initial = json.loads(project_threat_command(saved, ["create", "apps", "Apps", "--select"]))
    application = next(
        item
        for item in initial["elements"]
        if item["kind"] == "component" and item["name"] == "hello"
    )
    elf = next(item for item in initial["elements"] if item.get("path") == elf_path)
    project_threat_command(
        saved, ["set", application["id"], "--trust", "trusted", "--control", "controlled"]
    )
    project_threat_command(saved, ["set", elf["id"], "--fallible", "yes"])
    added = json.loads(project_threat_command(saved, ["add", "task", "worker"]))
    task = next(item for item in added["elements"] if item["kind"] == "task")
    project_threat_command(saved, ["bind", task["id"], application["id"]])
    project_threat_command(saved, ["add", "input", "uart", "--kind", "serial"])
    project_threat_command(saved, ["create", "alternative", "Alternative"])
    alternate = next(
        item for item in store.load_threat_models(saved.database) if item.model_id == "alternative"
    )
    incompatible = replace(alternate, model_id="other-os", rtos="other-os")
    store.save_threat_model(saved.database, incompatible, 0)
    before = store.load_threat_models(saved.database)
    selected = current_threat_model(saved)
    catalogue = project_details(None, "threat_models", 0, 2, saved_project=saved)
    second_page = project_details(None, "threat_models", 2, 2, saved_project=saved)
    assert catalogue["selected_model_id"] == "apps"
    assert catalogue["catalogue_revision"] == second_page["catalogue_revision"]
    assert catalogue["has_more"] is True
    summaries = catalogue["items"] + second_page["items"]
    assert next(item for item in summaries if item["model_id"] == "apps")["selected"] is True
    assert next(item for item in summaries if item["model_id"] == "other-os")["compatible"] is False
    alternative_view = project_details(
        None, "threat_elements", 0, 10, "alternative", saved_project=saved
    )
    assert alternative_view["model_id"] == "alternative"
    assert alternative_view["selected"] is False and alternative_view["selected_model_id"] == "apps"
    with pytest.raises(ValueError, match="unknown threat model"):
        project_details(None, "threat_model", 0, 1, "missing", saved_project=saved)
    with pytest.raises(ValueError, match="RTOS does not match"):
        project_details(None, "threat_model", 0, 1, "other-os", saved_project=saved)
    with pytest.raises(ValueError, match="invalid project details"):
        project_details(None, "components", 0, 1, "apps", saved_project=saved)

    collected: list[dict[str, Any]] = []
    offset = 0
    while True:
        page = project_details(None, "threat_elements", offset, 2, saved_project=saved)
        assert page["model_id"] == "apps" and page["model_version"] == selected.version
        assert len(json.dumps({"result": page, "truncated": False}, ensure_ascii=True)) <= (
            MAX_PROJECT_DETAILS_BYTES
        )
        collected.extend(page["items"])
        if not page["has_more"]:
            break
        offset += len(page["items"])
    app_row = next(item for item in collected if item["id"] == application["id"])
    elf_row = next(item for item in collected if item["id"] == elf["id"])
    task_row = next(item for item in collected if item["id"] == task["id"])
    assert (app_row["trust"], app_row["controllability"]) == ("trusted", "controlled")
    assert elf_row["component"] == {"id": application["id"], "kind": "application", "name": "hello"}
    assert (elf_row["path"], elf_row["sha256"], elf_row["project_status"]) == (
        elf_path,
        "cd" * 32,
        "declared",
    )
    assert (elf_row["trust"], elf_row["controllability"], elf_row["fallibility"]) == (
        "unknown",
        "unknown",
        "yes",
    )
    assert task_row["component"] == elf_row["component"]
    assert task_row["trust"] == "unknown"
    assert any(item["kind"] == "input" and item["subtype"] == "serial" for item in collected)
    assert store.load_threat_models(saved.database) == before
    assert current_threat_model(saved) == selected

    store.save_threat_model(saved.database, replace(alternate, version=2, name="New name"), 1)
    updated_catalogue = project_details(None, "threat_models", 0, 2, saved_project=saved)
    assert updated_catalogue["selected_model_version"] == catalogue["selected_model_version"]
    assert updated_catalogue["catalogue_revision"] != catalogue["catalogue_revision"]

    updated = projects.update(
        saved,
        replace(
            context, artifacts=(*loaded.artifacts[:-1], ProjectArtifact(elf_path, 3, "ef" * 32))
        ),
    )
    with pytest.raises(ValueError, match="project context changed"):
        project_details(None, "threat_elements", 0, 5, saved_project=saved)
    changed = project_details(None, "threat_elements", 0, 10, saved_project=updated)
    assert (
        next(item for item in changed["items"] if item["id"] == elf["id"])["project_status"]
        == "changed"
    )


def test_threat_elements_obey_serialized_byte_limit(tmp_path: Path) -> None:
    project = ProjectContext.from_loaded(_loaded(tmp_path), NOW)
    saved = Projects(tmp_path / "projects").create("demo", "1", project)
    project_threat_command(saved, ["create", "apps", "Apps", "--select"])
    project_threat_command(saved, ["add", "input", "é" * 1400, "--kind", "serial"])
    current = current_threat_model(saved)
    assert current is not None
    with pytest.raises(ValueError, match="8192-byte result limit"):
        project_details(None, "threat_elements", len(current.elements) - 1, 1, saved_project=saved)


def test_project_threat_page_rejects_oversized_empty_page(tmp_path: Path) -> None:
    project = ProjectContext.from_loaded(_loaded(tmp_path), NOW)
    saved = Projects(tmp_path / "projects").create("demo", "1", project)
    model = project_threat_model(
        "x" * MAX_PROJECT_DETAILS_BYTES, "Large", "camelot", project.description
    )
    store.save_threat_model(saved.database, model, 0)
    select_threat_model(saved, model.model_id)
    with pytest.raises(ValueError, match="8192-byte result limit"):
        project_details(None, "threat_tasks", 0, 5, saved_project=saved)


def test_agent_can_retrieve_project_and_threat_details(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = AuditContextManager(clock=lambda: NOW)
    project = manager.set_project(_loaded(tmp_path))
    saved = Projects(tmp_path / "projects").create("audit-demo", "1", project)
    model = project_threat_model(
        "apps", "Applications", "camelot", project.description, compromised_applications=True
    )
    store.save_threat_model(saved.database, model, 0)
    select_threat_model(saved, "apps")
    project_threat_command(saved, ["upgrade"])
    project_threat_command(saved, ["duplicate", "other", "Other"])
    before = store.load_threat_models(saved.database)
    sections = (
        "identity",
        "components",
        "artifacts",
        "threat_models",
        "threat_model",
        "threat_components",
        "threat_elements",
    )
    provider = TrackedProvider(
        _calls(
            *(
                ToolCall(str(index), "project_details", {"section": section})
                for index, section in enumerate(sections)
            ),
            ToolCall(
                "alternative",
                "project_details",
                {"section": "threat_elements", "model_id": "other"},
            ),
        ),
        _answer("Done"),
        _calls(ToolCall("failure", "project_details", {"section": "threat_model"})),
        _answer("Unavailable"),
    )
    recorder = Recorder()
    recorder.release.set()
    client = FakeRpc({**_responses(), "target.context": json.loads(json.dumps(asdict(_context())))})
    controller = AgentController(
        AgentSettings(provider),
        client,
        approver=recorder.approver,
        sink=recorder.events.append,
        audit=manager,
        saved_project=lambda: saved,
    )

    async def exercise() -> None:
        try:
            assert (await controller.submit("Inspect the project")).reason == "completed"
            session = provider.sessions[0]
            results = [
                result
                for message in session.inputs
                if isinstance(message, ToolResults)
                for result in message.results
            ]
            assert len(results) == len(sections) + 1
            assert not any(result.is_error for result in results)
            pages = {
                page["section"]: page
                for result in results
                if result.call_id != "alternative"
                for page in [json.loads(result.content)["result"]]
            }
            assert pages["identity"]["items"][0]["dashboard_project"] == "audit-demo"
            assert "hello.elf" in json.dumps(pages["components"]["items"])
            assert pages["threat_model"]["model_version"] == 2
            assert any(
                item["controllability"] == "controlled"
                for item in pages["threat_components"]["items"]
            )
            elf = next(
                item
                for item in pages["threat_elements"]["items"]
                if item["kind"] == "elf" and item["component"]["name"] == "hello"
            )
            assert elf["component"]["name"] == "hello"
            assert elf["project_status"] == "digest_unavailable"
            assert pages["threat_models"]["selected_model_id"] == "apps"
            alternative = next(result for result in results if result.call_id == "alternative")
            other_page = json.loads(alternative.content)["result"]
            assert (other_page["model_id"], other_page["model_version"]) == ("other", 1)
            assert other_page["selected"] is False
            assert other_page["selected_model_id"] == "apps"
            assert store.load_threat_models(saved.database) == before
            selected = current_threat_model(saved)
            assert selected is not None
            assert selected.model_id == "apps"
            assert recorder.requests == []

            def unavailable(saved_project: object) -> None:
                raise PermissionError(13, "access denied", str(saved.database))

            monkeypatch.setattr(
                "silicore_dashboard.llm.project.details.current_threat_model", unavailable
            )
            await controller.submit("Inspect the model again")
            failure = [
                result
                for message in session.inputs
                if isinstance(message, ToolResults)
                for result in message.results
                if result.call_id == "failure"
            ][0]
            assert failure.is_error
            assert "PermissionError" in failure.content
            assert str(saved.database) not in failure.content
        finally:
            await controller.close()

    asyncio.run(exercise())


def test_agent_project_details_respect_serialized_byte_limit(tmp_path: Path) -> None:
    project = ProjectContext.from_loaded(_loaded(tmp_path), NOW)
    project = replace(
        project,
        artifacts=(
            ProjectArtifact("é" * 800, 1, "ab"),
            ProjectArtifact("é" * 800, 1, "cd"),
        ),
    )
    page = project_details(project, "artifacts", 0, 10)
    assert len(json.dumps({"result": page, "truncated": False}, ensure_ascii=True)) <= (
        MAX_PROJECT_DETAILS_BYTES
    )
    assert len(page["items"]) == 1
    assert page["has_more"] is True and page["byte_limited"] is True
    assert project_details(project, "artifacts", 1, 10)["has_more"] is False
    oversized = replace(project, artifacts=(ProjectArtifact("é" * 1400, 1, "ab"),))
    with pytest.raises(ValueError, match="exceeds the 8192-byte"):
        project_details(oversized, "artifacts", 0, 10)


@pytest.mark.parametrize(
    ("section", "offset", "limit"),
    [("unknown", 0, 1), ("components", -1, 1), ("artifacts", 0, 11), ("identity", True, 1)],
)
def test_agent_project_details_reject_invalid_requests(
    tmp_path: Path, section: str, offset: int, limit: int
) -> None:
    project = ProjectContext.from_loaded(_loaded(tmp_path), NOW)
    with pytest.raises(ValueError, match="invalid project details"):
        project_details(project, section, offset, limit)


def test_project_can_be_replaced_and_cleared(tmp_path: Path) -> None:
    """The latest project replaces the previous one; clearing forgets it."""
    manager = AuditContextManager(clock=lambda: NOW)
    first = manager.set_project(_loaded(tmp_path / "a"))
    second = manager.set_project(_loaded(tmp_path / "b"))
    assert manager.project is second and second != first
    assert second == ProjectContext.from_loaded(_loaded(tmp_path / "b"), NOW)
    manager.clear_project()
    assert manager.project is None


@pytest.mark.parametrize(
    ("source", "data", "reason"),
    [(" ", {}, None), ("rpc", None, None), ("rpc", {}, "both"), ("rpc", None, " ")],
)
def test_observations_require_provenance_and_one_outcome(
    source: str, data: dict[str, Any] | None, reason: str | None
) -> None:
    """An observation is either data or an explained absence, from a named source."""
    with pytest.raises(ValueError):
        AuditObservation(source, data, reason)


def test_unavailable_reasons_are_bounded() -> None:
    """Server error texts cannot flood the disclosed context."""
    observation = AuditObservation.unavailable("rpc", "x" * 1000)
    assert observation.unavailable_reason == "x" * 240


@pytest.mark.parametrize("timeout", [0, -1, 301, float("nan"), float("inf"), True])
def test_manager_rejects_unbounded_timeouts(timeout: float) -> None:
    """Every audit request is bounded in time."""
    with pytest.raises(ValueError, match="timeout"):
        AuditContextManager(timeout=timeout)


def test_audit_is_summarized_for_the_auditor(tmp_path: Path) -> None:
    """The dashboard summary names the project, its components and every part's state."""
    manager = AuditContextManager(clock=lambda: NOW)
    manager.set_project(_loaded(tmp_path))
    responses = _responses()
    responses["svd.peripherals"] = {"loaded": False}

    lines = [line.plain for line in describe_audit(_refresh(manager, responses))]

    assert lines[0] == f"Audit context captured {NOW}"
    assert f"  Project: camelot demo v1 · {tmp_path}" in lines
    assert any(
        line.startswith("    kernel (kernel) git v0.4.8 · sources unavailable locally")
        for line in lines
    )
    assert "  RTOS: camelot loaded · 0 task slot(s) (pyGdbServer rtos.status)" in lines
    assert "  Execution: stopped · core 0 (pyGdbServer target.status)" in lines
    assert "  Cores: 2 core(s) (pyGdbServer target.cores)" in lines
    assert any(line.startswith("  SVD: unavailable: no SVD device is loaded") for line in lines)
    assert "  Server: OCD openocd · GDB mi3 (pyGdbServer server.status)" in lines


def test_dashboard_audit_command_displays_and_saves_the_context(tmp_path: Path) -> None:
    """``audit FILE`` refreshes from the server, summarizes, then writes local JSON."""
    app = SilicoreDashboardApp("ws://127.0.0.1:1234")
    app._connected = True
    app._audit = AuditContextManager(clock=lambda: NOW)
    rpc = FakeRpc(_responses())
    app.client.request = rpc.request  # type: ignore[method-assign]
    app._append_output = Mock()
    app._write_output = Mock()
    target = tmp_path / "audit file.json"

    asyncio.run(app.execute_command(f'audit "{target}"'))

    assert {method for method, _, _ in rpc.requests} == set(_responses()) - {"target.context"}
    (lines,), _ = app._write_output.call_args
    assert lines[0].plain == f"Audit context captured {NOW}"
    assert json.loads(target.read_text("utf-8")) == app._audit.latest.to_json()
    messages = [call.args[0] for call in app._append_output.call_args_list]
    assert f"Audit context saved to {target}" in messages


def test_dashboard_audit_command_reports_usage_errors() -> None:
    """Extra arguments are rejected without contacting the server."""
    app = SilicoreDashboardApp("ws://127.0.0.1:1234")
    app._connected = True
    rpc = FakeRpc(_responses())
    app.client.request = rpc.request  # type: ignore[method-assign]
    app._append_output = Mock()

    asyncio.run(app.execute_command("audit a b"))

    assert rpc.requests == []
    app._append_output.assert_called_with("Usage: audit [FILE]", error=True)


def test_dossier_exports_only_work_in_scope_and_survives_restart(tmp_path: Path) -> None:
    """A live agent session and a restarted dashboard share the dossier, not earlier turns."""
    database = tmp_path / "projects" / "device" / "project.sqlite"
    report = tmp_path / "report.json"
    raw = tmp_path / "raw.json"
    fact = ContextFact("test", "fixture")
    context = TargetContext(
        "target", fact, fact, fact, fact, fact, fact, MemoryMapContext((), "fixture"), fact
    )
    responses = {
        **_responses(),
        "target.context": json.loads(json.dumps(asdict(context))),
        "command.execute": {"class": "done", "output": ["password=manual-value"]},
    }
    peripheral = {
        "name": "GPIO",
        "base_address": 4096,
        "description": "Port",
        "registers": [{"name": "CONTROL", "address_offset": 4, "description": None}],
    }
    responses["svd.peripherals"] = {
        "loaded": True,
        "device": "Device",
        "peripherals": [peripheral] * (MAX_SVD_PERIPHERALS + 1),
    }

    def dashboard() -> SilicoreDashboardApp:
        provider = ScriptedProvider(((TextDelta("observed"), TurnFinished()),) * 2)
        app = SilicoreDashboardApp(
            "ws://localhost", AgentSettings(provider, store_path=tmp_path / "session.db")
        )
        app._projects = Projects(tmp_path / "projects")
        app._connected = True
        app.client.request = FakeRpc(responses).request  # type: ignore[method-assign]
        app._append_output = Mock()
        app._append_rendered_output = Mock()
        app._write_output = Mock()
        app.refresh_credits = Mock()
        return app

    async def workflow() -> None:
        first = dashboard()
        assert first._agent is not None
        first._audit.set_project(_loaded(tmp_path))
        await first._manage_project(["--create", "device", "v1"])
        await first._agent_request("before capture")
        await first.execute_command('audit start "Firmware review"')
        audit_id = first._agent.audit_store().active_audit
        assert audit_id is not None
        procedure = tmp_path / "procedure.txt"
        procedure.write_text("policy")
        await first.execute_command(f'audit product attach document app "{procedure}"')
        await first.execute_command("audit product review update satisfied 99 operator wrong")
        await first.execute_command("audit product review update satisfied 1 operator accepted")
        await first._agent_request("password=agent-value")
        await first.execute_command("show version")
        await first.execute_command(f'audit --export "{database}"')
        first._append_output.assert_called_with(
            "export destination would overwrite the audit database", error=True
        )
        await first._agent.close()

        second = dashboard()
        assert second._agent is not None
        await second._manage_project(["--load", "device"])
        await second.execute_command(f"audit resume {audit_id}")
        await second._agent_request("after restart")
        await second.execute_command(f'audit --export "{report}"')
        assert json.loads(report.read_text())["audit"]["status"] == "open"
        await second.execute_command("audit stop")
        second._connected = False
        await second.execute_command(f'audit --export "{report}"')
        await second.execute_command(f'audit --export "{raw}" --id {audit_id} --raw')
        await second._agent.close()

    asyncio.run(workflow())
    text = report.read_text()
    document = json.loads(text)
    assert document["audit"]["status"] == "closed"
    assert document["redacted"] and "manual-value" not in text and "agent-value" not in text
    assert "before capture" not in text
    assert {"llm_user", "llm_assistant", "manual_start", "manual_result"} <= {
        event["kind"] for event in document["events"]
    }
    assert len(document["sessions_llm"]) == 2
    assert [item["stage"] for item in document["snapshots"]] == ["initial", "resumed", "final"]
    svd = document["snapshots"][0]["data"]["svd"]["data"]
    assert len(svd["peripherals"]) == MAX_SVD_PERIPHERALS + 1
    assert svd["peripherals"][-1] == peripheral
    assert any("interrupted" in gap["reason"] for gap in document["collection_gaps"])
    assert "password=manual-value" in raw.read_text()
    results = [event["payload"] for event in document["events"] if event["kind"] == "manual_result"]
    assert any(
        r["outcome"] == "error" and "current evidence" in r["data"]["message"] for r in results
    )
    revisions = [r["data"]["product_audit"] for r in results if "product_audit" in r["data"]]
    created, attached, reviewed, reopened = revisions
    assert created["revision"] == 0 and attached["revision"] == 1
    assert reviewed["sha256"] == reopened["sha256"]
    assert reviewed["record"]["action"]["evidence_id"] == 1
    assert reopened["report"]["history"][0] == attached["record"]
    assert reopened["report"]["coverage"]["satisfied"] == 1


def test_product_agent_drafts_are_journaled_not_decisions(tmp_path: Path) -> None:
    """Approve metadata and drafts, rejecting stale sessions and invalid evidence."""
    proposal = {
        "requirement": "update",
        "evidence_id": 1,
        "confidence": "low",
        "proposal": "Request a signed procedure",
        "rationale": "Only a file reference was provided",
    }
    provider = TrackedProvider(
        _calls(ToolCall("a", "audit_requirements", {})),
        _calls(ToolCall("b", "audit_evidence", {"requirement": "update"})),
        _calls(ToolCall("c", "audit_propose", {**proposal, "evidence_id": 99})),
        _calls(ToolCall("d", "audit_propose", proposal)),
        _answer("Draft only"),
        _calls(ToolCall("e", "audit_requirements", {})),
        _answer("Revoked"),
    )
    recorder = Recorder()
    recorder.release.set()
    db = tmp_path / "release" / "project.sqlite"
    doc = tmp_path / "policy.txt"
    doc.write_text("not disclosed")
    settings = AgentSettings(provider, store_path=tmp_path / "session.db")
    app = SilicoreDashboardApp("ws://localhost")
    app._append_output = Mock()
    app.client.request = FakeRpc(
        {
            **_responses(),
            "target.context": json.loads(json.dumps(asdict(_context()))),
        }
    ).request
    controller = AgentController(
        settings,
        app.client,
        approver=recorder.approver,
        sink=recorder.events.append,
        audit=app._audit,
    )

    async def run() -> None:
        execute = app._execute_audit_command
        journal = controller.audit_store()
        app._audit_journal = journal
        journal.start_audit("test", (await app._audit.refresh(app.client)).to_json())
        try:
            await _select_product(app, db, create=True)
            await execute(f'audit product attach document controller "{doc}"')
            await execute("audit product share tools")
            await controller.submit("Review")
            await execute("audit product share off")
            await controller.submit("Check again")
            session = provider.sessions[0]
            results = [
                message.results[0] for message in session.inputs if isinstance(message, ToolResults)
            ]
            assert [r.is_error for r in results] == [False, False, True, False, True]
            assert "policy.txt" not in results[1].content
            assert "pending_human_review" in results[3].content
            assert len(recorder.requests) == 5
            _, events = journal.read_audit()
            assert any(
                e["kind"] == "llm_tool_result" and "pending_human_review" in str(e) for e in events
            )
            assert len(store.load(db).records) == 1
        finally:
            await controller.close()

    asyncio.run(run())


def test_invalid_report_preserves_destination(tmp_path: Path) -> None:
    """Validation must happen before overwriting an existing export."""
    path = tmp_path / "report.json"
    path.write_text("existing")
    with pytest.raises(ValueError, match="does not match the schema"):
        write_report(path, {"schema_version": 1})
    assert path.read_text() == "existing"


def test_masked_report_omits_encoded_upload_from_approval() -> None:
    """The encoded RPC copy must not undo masking of the human-readable plan."""
    events = [
        {
            "sequence": 1,
            "kind": "approval_requested",
            "payload": {
                "request": {
                    "plan": {"content": "password=example"},
                    "rpc_calls": [
                        {"method": "workspace.upload", "params": {"content": "encoded-copy"}}
                    ],
                }
            },
        }
    ]
    metadata = {"title": "test", "stopped_at": None}
    masked = json.dumps(make_report(metadata, events, Redactor()))
    assert "password=example" not in masked and "encoded-copy" not in masked
    assert "encoded-copy" in json.dumps(make_report(metadata, events, None))
