# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Offline firmware reverse review and annotation workflow."""

import asyncio
import hashlib
import json
import sqlite3
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest
from textual.widgets import (
    Button,
    Checkbox,
    Collapsible,
    Input,
    RichLog,
    Select,
    Static,
    TabbedContent,
    Tree,
)

from silicore_analysis import FirmwareAnalysis, MemoryReference, load_svd_device
from silicore_dashboard.analysis import AnalysisError, save_analysis_result
from silicore_dashboard.analysis.provider import StaticReferenceScan
from silicore_dashboard.analysis.provider import save_cfg_result
from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.audit import ProjectContext
from silicore_dashboard.firmware import FirmwareImage, FirmwareWorkspace, firmware_input_digest
from silicore_dashboard.llm.contracts import ActionPlan, PlannedAction, ToolCall, ToolResult
from silicore_dashboard.llm.orchestrator import AgentPlan, AgentToolResults
from silicore_dashboard.llm.skills import SkillError
import silicore_dashboard.llm.skills.loader as skills_loader
from silicore_dashboard.llm.store import ContextStore, EntryKind, FirmwareConclusionDraft
from silicore_dashboard.reverse import (
    approve_proposal,
    export_annotations,
    load_reverse_snapshot,
    merged_call_graph,
    read_annotations,
    remove_annotation,
    validate_cfg_results,
)
from silicore_dashboard.reverse_screen import ReversePanel
from silicore_dashboard.project import load_project
from silicore_dashboard.project_state import load_target_svd
from silicore_dashboard.projects import Projects
from silicore_dashboard.reverse import TargetSvd, verify_reverse_snapshot
from silicore_dashboard.rpc import RpcError
from test_analysis import _analysis_result, _raw_image
from test_llm_gateway import _snapshot
from test_llm_store import _context
from test_project import FakeProjectRpc, _make_project


@pytest.fixture
def review(tmp_path: Path) -> tuple[FirmwareWorkspace, FirmwareImage, Path, Path]:
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    result = _analysis_result(image, firmware_input_digest(image))
    result["provider"] = "fixture"
    result["functions"] = [
        {
            "start": 0x08001000,
            "end": 0x08001004,
            "name": "FUN_08001000",
            "instructions": [
                {"address": 0x08001000, "bytes": "0120", "mnemonic": "mov", "operands": ["r0", "1"]}
            ],
            "memory_references": [
                {"source": 0x08001000, "target": 0x48000000, "kind": "WRITE"},
                {"source": 0x08001002, "target": 0x48000004, "kind": "WRITE"},
            ],
            "calls": [{"source": 0x08001002, "target": 0x08002000, "target_name": "helper"}],
            "basic_blocks": [{"start": 0x08001000, "end": 0x08001004, "successors": []}],
        },
        {
            "start": 0x08002000,
            "end": 0x08002002,
            "name": "other_helper",
            "instructions": [
                {"address": 0x08002000, "bytes": "7047", "mnemonic": "bx", "operands": ["lr"]}
            ],
            "memory_references": [],
            "calls": [],
            "basic_blocks": [],
        },
    ]
    save_analysis_result(image, "fixture", result)
    svd = tmp_path / "stm32.svd"
    svd.write_text(
        """<device><name>STM32Test</name><addressUnitBits>8</addressUnitBits>
        <peripherals><peripheral><name>GPIOA</name><baseAddress>0x48000000</baseAddress>
        <registers>
        <register><name>MODER</name><addressOffset>0</addressOffset><size>32</size></register>
        <register><name>OTYPER</name><addressOffset>4</addressOffset><size>32</size></register>
        </registers></peripheral></peripherals></device>""",
        encoding="utf-8",
    )
    skills = Path(__file__).resolve().parents[1] / "dashboard/skills"
    return workspace, image, svd, skills


def test_offline_review_approves_exports_and_removes_annotation(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path], tmp_path: Path
) -> None:
    _, image, svd, skills = review
    snapshot = load_reverse_snapshot(image, "fixture", svd, skills)
    assessment = snapshot.assessments[0]
    assert assessment.proposals[0].suggested_name == "configure_gpioa"
    document = approve_proposal(snapshot, assessment, 0)
    assert document["annotations"][0]["original_name"] == "FUN_08001000"
    with pytest.raises(ValueError, match="already has"):
        approve_proposal(snapshot, assessment, 0)
    assert read_annotations(snapshot) == document
    destination = tmp_path / "annotations.json"
    assert export_annotations(snapshot, destination) == 1
    assert json.loads(destination.read_text()) == document
    with pytest.raises(FileExistsError):
        export_annotations(snapshot, destination)
    assert remove_annotation(snapshot, 0x08001000)["annotations"] == []


def test_project_restores_offline_reverse_svd_cfg_and_selection(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, fixture_image, svd, skills = review
    monkeypatch.setattr("silicore_dashboard.app.bundled_skills_directory", lambda: skills)
    source_result = json.loads((fixture_image.directory / "analysis/fixture-v1.json").read_bytes())
    source_root = tmp_path / "source"
    _make_project(source_root)
    projects = Projects(tmp_path / "projects")

    class Provider:
        provider_id = "fixture"

        def analyze(self, image: FirmwareImage) -> dict[str, Any]:
            result = _analysis_result(image, firmware_input_digest(image))
            result["provider"] = self.provider_id
            result["functions"] = json.loads(json.dumps(source_result["functions"]))
            result["functions"][0]["calls"].append(
                {"source": 0x08001000, "target": 0x08003000, "target_name": "cfg_helper"}
            )
            return result

        def resolve_memory_references(
            self, image: FirmwareImage, analysis: FirmwareAnalysis
        ) -> StaticReferenceScan:
            return StaticReferenceScan(
                ((0x08001000, MemoryReference(0x08001002, 0x48000000, "WRITE")),),
                ("partial scan",),
            )

        def explore_paths(
            self, image: FirmwareImage, operation: str, arguments: dict[str, Any]
        ) -> dict[str, Any]:
            return {"operation": operation}

    async def exercise() -> None:
        loaded = await load_project(FakeProjectRpc(), source_root, "camelot")
        context = ProjectContext.from_loaded(loaded, "now")
        alpha = projects.create("alpha", "1", context)
        projects.create("beta", "1", context)
        provider = Provider()
        workspace = FirmwareWorkspace(alpha.firmware)
        image = _raw_image(workspace, tmp_path)
        result = _analysis_result(image, firmware_input_digest(image))
        result["provider"] = "fixture"
        result["functions"] = source_result["functions"]
        save_analysis_result(image, "fixture", result)

        app = SilicoreDashboardApp(
            "ws://127.0.0.1:1",
            firmware_workspace=tmp_path / "standalone",
            analysis_provider=provider,
        )
        app._projects = projects
        app.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))
        app.client.request = AsyncMock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await app.execute_command("project select alpha")
            await app.execute_command(f"svd read {svd}")
            await app.execute_command("firmware list")
            await app.execute_command("firmware select 1")
            await app.execute_command("firmware reverse 1")
            await app.execute_command("firmware cfg 1")
            panel = app.query_one(ReversePanel)
            assert panel._snapshot is not None, "\n".join(
                line.text for line in app.query_one("#command-output", RichLog).lines
            )
            assert panel._snapshot.reference_sha256
            assert panel._snapshot.cfg_results
            assert panel._snapshot.assessments, "\n".join(
                line.text for line in app.query_one("#command-output", RichLog).lines
            )
            assert panel._snapshot.assessments[0].proposals[0].suggested_name == "configure_gpioa"
            original_reference = panel._snapshot.reference_sha256
            other = _raw_image(workspace, tmp_path)
            await app.execute_command("firmware list")
            await app.execute_command(f"firmware select {other.image_id}")
            assert panel._snapshot is None
            await app.execute_command("firmware select 1")
            assert panel._snapshot is not None
            assert panel._snapshot.reference_sha256 == original_reference
            changed_result = provider.analyze(image)
            changed_result["functions"][0]["name"] = "new_analysis"
            save_analysis_result(image, "fixture", changed_result)
            await app.execute_command("project select beta")
            assert panel._snapshot is None
            assert app._local_svd is None
            svd.unlink()
            await app.execute_command("project select alpha")
            assert app._selected_firmware == image.image_id
            assert app._local_svd is not None and app._local_svd[0].is_file()
            assert panel._snapshot is not None
            assert panel._snapshot.reference_sha256 == original_reference
            assert panel._snapshot.analysis.functions[0].name == "FUN_08001000"
            assert panel._snapshot.reference_limitations == ("partial scan",)
            assert panel._snapshot.assessments[0].proposals[0].suggested_name == "configure_gpioa"
            assert 0x08003000 in {
                call.target for call in merged_call_graph(panel._snapshot)[0x08001000].calls
            }
            assert "Historical" in str(app.query_one("#project-context", Static).render())
            with sqlite3.connect(alpha.database) as db:
                commands = [
                    row[0]
                    for row in db.execute(
                        "SELECT command FROM dashboard_analysis_events_v1 ORDER BY id"
                    )
                ]
            assert commands == [
                "svd read " + str(svd),
                "firmware list",
                "firmware select 1",
                "firmware reverse 1",
                "firmware cfg 1",
                "firmware list",
                f"firmware select {other.image_id}",
                "firmware select 1",
            ]
            with ContextStore(alpha.database) as journal:
                journal.create_session("session", "provider", _context())
                journal.append(
                    "session",
                    EntryKind.TOOL_CALL,
                    {
                        "call_id": "call",
                        "name": "firmware_cfg",
                        "arguments": {"image_id": image.image_id},
                    },
                )
                journal.append(
                    "session",
                    EntryKind.TOOL_RESULT,
                    {"call_id": "call", "content": "result", "is_error": False},
                )
            history = json.loads(await app._manage_project(["history"]))
            assert len(history["items"]) == 9
            tool = next(item for item in history["items"] if item["source"] == "tool")
            assert tool["result"]["content"] == "result"
            destination = tmp_path / "history.json"
            await app._manage_project(["export-history", str(destination)])
            assert len(json.loads(destination.read_text())) == 9
            assert destination.stat().st_mode & 0o777 == 0o600
            with pytest.raises(FileExistsError):
                await app._manage_project(["export-history", str(destination)])
            await app.execute_command("project close")
            assert app._saved_project is None
            assert app._firmware_workspace.root == tmp_path / "standalone"
            app.client.request.assert_not_awaited()  # type: ignore[attr-defined]
        reopened = SilicoreDashboardApp(
            "ws://127.0.0.1:1",
            firmware_workspace=tmp_path / "standalone",
            analysis_provider=provider,
        )
        reopened._projects = projects
        reopened.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))
        reopened.client.request = AsyncMock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
        async with reopened.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await reopened.execute_command("project select alpha")
            panel = reopened.query_one(ReversePanel)
            assert panel._snapshot is not None
            assert panel._snapshot.reference_sha256 == original_reference
            assert panel._snapshot.cfg_results
            assert reopened._local_svd is not None
            archived = image.directory / "analysis" / (
                f"fixture-snapshot-{panel._snapshot.result_sha256}.json"
            )
            archived_content = archived.read_bytes()
            archived.write_bytes(archived_content + b" ")
            await reopened.execute_command("project select beta")
            await reopened.execute_command("project select alpha")
            assert panel._snapshot is None
            archived.write_bytes(archived_content)
            assert reopened._local_svd is not None
            reopened._local_svd[0].write_text("changed")
            await reopened.execute_command("project select beta")
            await reopened.execute_command("project select alpha")
            assert panel._snapshot is None
            output = "\n".join(
                line.text for line in reopened.query_one("#command-output", RichLog).lines
            )
            assert "Project state could not be restored" in output
            reopened.client.request.assert_not_awaited()  # type: ignore[attr-defined]

    asyncio.run(exercise())


def test_project_target_svd_restores_as_historical(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path], tmp_path: Path
) -> None:
    _, fixture_image, svd, _ = review
    source_result = json.loads((fixture_image.directory / "analysis/fixture-v1.json").read_bytes())
    source_root = tmp_path / "source"
    _make_project(source_root)
    projects = Projects(tmp_path / "projects")

    async def exercise() -> None:
        loaded = await load_project(FakeProjectRpc(), source_root, "camelot")
        saved = projects.create("alpha", "1", ProjectContext.from_loaded(loaded, "now"))
        device = load_svd_device(svd)
        digest = hashlib.sha256(
            json.dumps(device, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
                "ascii"
            )
        ).hexdigest()
        context_id = _snapshot()["context_id"]
        capture = SilicoreDashboardApp("ws://127.0.0.1:1")
        capture._saved_project = saved
        capture._connected = True
        capture._append_output = Mock()
        capture._append_rendered_output = Mock()
        capture.refresh_svd_tree = AsyncMock()  # type: ignore[method-assign]

        async def request(method: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
            if method == "command.execute":
                return {"class": "done", "output": []}
            if method == "target.context":
                return _snapshot()
            if method == "svd.correlation_snapshot":
                return {"schema_version": 1, "device": device, "sha256": digest}
            raise AssertionError(f"unexpected RPC: {method}")

        capture.client.request = request  # type: ignore[method-assign]
        await capture.execute_command("svd load")
        assert load_target_svd(saved) == TargetSvd(device, digest, context_id)
        assert capture._project_target_svd == TargetSvd(device, digest, context_id)
        image = _raw_image(FirmwareWorkspace(saved.firmware), tmp_path)
        result = _analysis_result(image, firmware_input_digest(image))
        result["provider"] = "fixture"
        result["functions"] = source_result["functions"]
        save_analysis_result(image, "fixture", result)
        provider = Mock(spec_set=["provider_id", "analyze"])
        provider.provider_id = "fixture"
        app = SilicoreDashboardApp("ws://127.0.0.1:1", analysis_provider=provider)
        app._projects = projects
        app.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))
        app.client.request = AsyncMock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await app.execute_command("project select alpha")
            await app.execute_command(f"firmware reverse {image.image_id}")
            snapshot = app.query_one(ReversePanel)._snapshot
            assert snapshot is not None and snapshot.target_context_id == context_id
            assert snapshot.profile is not None
            with pytest.raises(ValueError, match="target context or SVD changed"):
                verify_reverse_snapshot(snapshot)
            await app.execute_command("project close")
            await app.execute_command("project select alpha")
            restored = app.query_one(ReversePanel)._snapshot
            assert restored is not None and restored.target_context_id == context_id
            assert restored.profile == snapshot.profile
            with pytest.raises(ValueError, match="target context or SVD changed"):
                verify_reverse_snapshot(restored)
            app.client.request.assert_not_awaited()  # type: ignore[attr-defined]

    asyncio.run(exercise())


def test_review_without_skill_or_svd_and_rejects_stale_svd(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    _, image, svd, skills = review
    no_svd = load_reverse_snapshot(image, "fixture", None, None)
    assert no_svd.profile is None and no_svd.analysis.functions
    no_skill = load_reverse_snapshot(image, "fixture", svd, None)
    assert no_skill.profile is not None and not no_skill.assessments
    snapshot = load_reverse_snapshot(image, "fixture", svd, skills)
    svd.write_text(svd.read_text() + "\n")
    with pytest.raises(ValueError, match="SVD changed"):
        approve_proposal(snapshot, snapshot.assessments[0], 0)


def test_cfg_contributions_preserve_reverse_and_accumulate(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    _, image, svd, skills = review
    base_path = image.directory / "analysis" / "fixture-v1.json"
    base_bytes = base_path.read_bytes()
    before = load_reverse_snapshot(image, "fixture", svd, skills)
    approve_proposal(before, before.assessments[0], 0)
    result = json.loads(base_bytes)
    result["functions"][0]["calls"].append(
        {"source": 0x08001000, "target": 0x08003000, "target_name": "new_helper"}
    )
    result["functions"].append(
        {
            "start": 0x08003000,
            "end": 0x08003002,
            "name": "new_helper",
            "instructions": [],
            "memory_references": [],
            "calls": [],
            "basic_blocks": [],
        }
    )
    first = save_cfg_result(image, "fixture", result)
    result["functions"][0]["calls"].append(
        {"source": 0x08001000, "target": 0x08004000, "target_name": None}
    )
    save_cfg_result(image, "fixture", result)
    snapshot = load_reverse_snapshot(image, "fixture", svd, skills)
    graph = merged_call_graph(snapshot)
    assert base_path.read_bytes() == base_bytes
    assert len(snapshot.cfg_results) == 2
    assert graph[0x08001000].name == "FUN_08001000"
    assert {call.target for call in graph[0x08001000].calls} == {
        0x08002000,
        0x08003000,
        0x08004000,
    }
    assert 0x08003000 in graph
    assert snapshot.profile == before.profile
    assert read_annotations(snapshot)["annotations"][0]["applied_name"] == "configure_gpioa"
    first.write_bytes(first.read_bytes() + b" ")
    with pytest.raises(ValueError, match="digest"):
        load_reverse_snapshot(image, "fixture", svd, skills)


def test_cfg_rejects_incompatible_architecture(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    _, image, svd, skills = review
    result = json.loads((image.directory / "analysis" / "fixture-v1.json").read_bytes())
    result["program"]["language_id"] = "x86"
    save_cfg_result(image, "fixture", result)
    with pytest.raises(ValueError, match="incompatible"):
        load_reverse_snapshot(image, "fixture", svd, skills)


@pytest.mark.parametrize(
    ("reverse_language", "cfg_language", "compatible"),
    [
        ("ARM:LE:32:v8-m", "ARMEL", True),
        ("RISCV:LE:64:default", "RISCV64", True),
        ("RISCV:LE:32:default", "RISCV64", False),
        ("x86:LE:64:default", "AMD64", True),
        ("x86:LE:32:default", "AMD64", False),
    ],
)
def test_cfg_requires_compatible_architectures(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
    reverse_language: str,
    cfg_language: str,
    compatible: bool,
) -> None:
    _, image, _, _ = review
    snapshot = load_reverse_snapshot(image, "fixture", None, None)
    analysis = snapshot.analysis
    reverse = replace(analysis, program=replace(analysis.program, language_id=reverse_language))
    cfg = replace(analysis, program=replace(analysis.program, language_id=cfg_language))
    if compatible:
        validate_cfg_results(reverse, ((cfg, "digest"),))
    else:
        with pytest.raises(ValueError, match="incompatible"):
            validate_cfg_results(reverse, ((cfg, "digest"),))


def test_cfg_uses_angr_when_reverse_provider_is_ghidra(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace, image, svd, skills = review
    result = json.loads((image.directory / "analysis" / "fixture-v1.json").read_bytes())
    result["provider"] = "ghidra"
    save_analysis_result(image, "ghidra", result)
    ghidra = Mock(spec_set=["provider_id", "analyze"])
    ghidra.provider_id = "ghidra"
    cfg = json.loads(json.dumps(result))
    cfg["provider"] = "angr"
    cfg["program"]["language_id"] = "ARMEL"
    cfg["functions"][0]["calls"].append(
        {"source": 0x08001000, "target": 0x08003000, "target_name": "angr_helper"}
    )

    class FakeAngr:
        provider_id = "angr"

        def analyze(self, image: FirmwareImage) -> dict[str, Any]:
            return cfg

        def explore_paths(
            self, image: FirmwareImage, operation: str, arguments: dict[str, Any]
        ) -> dict[str, Any]:
            raise AssertionError("path exploration is not requested")

    monkeypatch.setattr("silicore_dashboard.app.AngrProvider", FakeAngr)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=ghidra
    )
    monkeypatch.setattr(app, "_append_output", Mock())
    outcome = asyncio.run(app._execute_firmware_command(f"firmware cfg {image.image_id}"))
    assert outcome is not None and outcome["provider"] == "angr"
    snapshot = load_reverse_snapshot(image, "ghidra", svd, skills)
    assert snapshot.profile is not None
    assert len(snapshot.cfg_results) == 1
    assert any(call.target == 0x08003000 for call in merged_call_graph(snapshot)[0x08001000].calls)
    ghidra.analyze.assert_not_called()


def test_firmware_tab_shows_commands_until_reverse_is_loaded(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    workspace, image, _, _ = review

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            app.query_one("#central-tabs", TabbedContent).active = "reverse-tab-image"
            await pilot.pause()
            empty = app.query_one("#reverse-empty", Static)
            assert empty.display
            assert "firmware dump" in str(empty.render())
            assert "firmware select" in str(empty.render())
            assert "svd read" in str(empty.render())
            assert "firmware reverse" in str(empty.render())
            assert not app.query_one("#reverse-call-tree", Tree).display
            assert not app.query_one("#reverse-settings", Collapsible).display
            assert not app.query_one("#reverse-image-view", RichLog).display
            await app.execute_command(f"firmware select {image.image_id}")
            app.query_one("#central-tabs", TabbedContent).active = "reverse-tab-image"
            await pilot.pause()
            assert empty.display
            assert not app.query_one("#reverse-call-tree", Tree).display

    asyncio.run(exercise())


@pytest.mark.parametrize("size", [(160, 55), (80, 24)])
@pytest.mark.parametrize("editable_install", [False, True])
def test_offline_firmware_reverse_uses_loaded_svd_and_renders_call_tree(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
    size: tuple[int, int],
    editable_install: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace, image, svd, skills = review
    if editable_install:
        root = skills.parent
        metadata = json.dumps({"url": root.as_uri(), "dir_info": {"editable": True}})
        package = SimpleNamespace(files=(), read_text=lambda _: metadata)
        monkeypatch.setattr(skills_loader, "distribution", lambda _: package)
        monkeypatch.setattr(
            skills_loader,
            "__file__",
            str(root / "src/silicore_dashboard/llm/skills/loader.py"),
        )
    provider = Mock(spec_set=["provider_id", "analyze"])
    provider.provider_id = "fixture"
    provider.analyze.side_effect = AssertionError("existing analysis should be reused")
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))
    app.client.request = AsyncMock()

    async def exercise() -> None:
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            await app.execute_command(f'svd read "{svd}"')
            await app.execute_command("firmware list")
            await app.execute_command("firmware reverse 1")
            await pilot.pause()
            panel = app.query_one(ReversePanel)
            app.query_one("#central-tabs", TabbedContent).active = "reverse-tab-image"
            await pilot.pause(0.3)
            assert panel._snapshot is not None
            assert not app.query_one("#reverse-empty", Static).display
            assert panel._snapshot.profile is not None
            assert panel._snapshot.profile.functions[0].accesses
            tree = app.query_one("#reverse-call-tree", Tree)
            labels = [str(node.label) for node in tree.root.children]
            assert any("configure_gpioa" in label and "[proposal" in label for label in labels), (
                labels,
                panel._snapshot.assessments,
            )
            root = tree.root.children[0]
            assert tree.region.height >= 5
            assert tree.region.intersection(app.query_one("#panels").region).height >= 3
            app.query_one("#central-tabs", TabbedContent).query_one("ContentTabs").focus()
            await pilot.press("tab")
            assert app.focused is tree
            tree.move_cursor(tree.root)
            await pilot.press("down", "space")
            await pilot.pause()
            assert any("other_helper" in str(node.label) for node in root.children)
            await pilot.press("down")
            assert tree.cursor_node is root.children[0]
            await pilot.press("up", "space")
            assert not root.is_expanded
            assert not app.query("#reverse-load")
            assert not app.query("#reverse-refresh")
            assert (
                "GPIOA" in str(app.query_one("#svd-tree", Tree).root.label)
                or len(app.query_one("#svd-tree", Tree).root.children) == 1
            )
            provider.analyze.assert_not_called()
            app.client.request.assert_not_called()

    asyncio.run(exercise())


def test_stale_image_refresh_does_not_clear_new_reverse(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace, image, svd, skills = review
    snapshot = load_reverse_snapshot(image, "fixture", svd, skills)
    started, release = Event(), Event()

    def stale_listing() -> tuple[FirmwareImage, ...]:
        started.set()
        if not release.wait(5):
            raise TimeoutError("test did not release image listing")
        return ()

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            panel = app.query_one(ReversePanel)
            monkeypatch.setattr(panel._workspace, "list_images", stale_listing)
            refresh = asyncio.create_task(panel._refresh_images())
            try:
                assert await asyncio.to_thread(started.wait, 5)
                panel.show_reverse(snapshot, None, "test entry")
            finally:
                release.set()
            assert not await refresh
            assert panel._snapshot is snapshot
            assert not app.query_one("#reverse-empty", Static).display

    asyncio.run(exercise())


def test_reverse_progress_and_cfg_are_sequenced(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace, image, svd, _ = review
    result = json.loads((image.directory / "analysis" / "fixture-v1.json").read_text())
    result["functions"][0]["calls"].append(
        {"source": 0x08001000, "target": 0x08003000, "target_name": "cfg_helper"}
    )
    scan_started, release_scan, cfg_started = Event(), Event(), Event()

    class PausedProvider:
        provider_id = "fixture"

        def resolve_memory_references(
            self, image: FirmwareImage, analysis: FirmwareAnalysis
        ) -> StaticReferenceScan:
            scan_started.set()
            if not release_scan.wait(10):
                raise TimeoutError("test did not release reverse scan")
            return StaticReferenceScan((), ())

        def analyze(self, image: FirmwareImage) -> dict[str, Any]:
            cfg_started.set()
            return {**result, "limitations": ["Updated CFG analysis."]}

        def explore_paths(
            self, image: FirmwareImage, operation: str, arguments: dict[str, Any]
        ) -> dict[str, Any]:
            raise AssertionError("path exploration is not requested")

    provider = PausedProvider()
    monkeypatch.setattr("silicore_dashboard.app._REVERSE_PROGRESS_SECONDS", 0.1)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))

    async def exercise() -> None:
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await app.execute_command(f'svd read "{svd}"')
            await app.execute_command("firmware list")
            await app.execute_command("firmware select 1")
            command = app.query_one("#command", Input)
            command.value = "firmware reverse 1"
            command.focus()
            await pilot.press("enter")
            try:
                assert await asyncio.to_thread(scan_started.wait, 5), "\n".join(
                    line.text for line in app.query_one("#command-output", RichLog).lines
                )
                await pilot.pause()
                text = "\n".join(
                    line.text for line in app.query_one("#command-output", RichLog).lines
                )
                assert "Reverse starting" in text
                assert "memory references" in text
                await pilot.pause(0.3)
                text = "\n".join(
                    line.text for line in app.query_one("#command-output", RichLog).lines
                )
                assert "memory scan still running" in text
                assert "progress" in str(app.query_one("#reverse-empty", Static).render()).lower()
                command.value = "firmware cfg 1"
                await pilot.press("enter")
                await pilot.pause(0.3)
                assert not cfg_started.is_set()
            finally:
                release_scan.set()
            assert await asyncio.to_thread(cfg_started.wait, 10)
            for _ in range(50):
                await pilot.pause(0.1)
                if app._manual_running == 0:
                    break
            assert app._manual_running == 0
            app.query_one("#central-tabs", TabbedContent).active = "reverse-tab-image"
            await pilot.pause()
            assert app.query_one(ReversePanel)._snapshot is not None
            assert app.query_one("#reverse-call-tree", Tree).root.children
            assert not app.query_one("#reverse-stale-warning", Static).display
            panel = app.query_one(ReversePanel)
            assert panel._snapshot is not None and panel._snapshot.profile is not None
            tree = app.query_one("#reverse-call-tree", Tree)
            root = tree.root.children[0]
            assert "configure_gpioa" in str(root.label)
            root.expand()
            await pilot.pause()
            assert any(
                "cfg_helper" in str(node.label) and "[CFG]" in str(node.label)
                for node in root.children
            )
            text = "\n".join(line.text for line in app.query_one("#command-output", RichLog).lines)
            assert "Reverse finished" in text

    asyncio.run(exercise())


def test_svd_read_select_and_reverse_are_sequenced(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace, image, svd, _ = review
    loading, release = Event(), Event()
    provider = Mock(spec_set=["provider_id", "analyze"])
    provider.provider_id = "fixture"

    def slow_load(path: Path) -> dict[str, Any]:
        loading.set()
        if not release.wait(10):
            raise TimeoutError("test did not release SVD loading")
        return load_svd_device(path)

    monkeypatch.setattr("silicore_dashboard.app.load_svd_device", slow_load)
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))
    app.client.request = AsyncMock()

    async def exercise() -> None:
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await app.execute_command("firmware list")
            read = asyncio.create_task(app.execute_command(f'svd read "{svd}"'))
            try:
                assert await asyncio.to_thread(loading.wait, 5)
                select = asyncio.create_task(app.execute_command("firmware select 1"))
                await asyncio.sleep(0)
                reverse = asyncio.create_task(app.execute_command("firmware reverse"))
                await pilot.pause(0.1)
                assert not select.done() and not reverse.done()
            finally:
                release.set()
            await asyncio.gather(read, select, reverse)
            snapshot = app.query_one(ReversePanel)._snapshot
            assert snapshot is not None and snapshot.image.image_id == image.image_id
            assert snapshot.profile is not None and snapshot.profile.functions[0].accesses
            app.client.request.assert_not_called()

    asyncio.run(exercise())


def test_failed_reverse_restores_empty_state(
    tmp_path: Path,
) -> None:
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = _raw_image(workspace, tmp_path)
    provider = Mock(spec_set=["provider_id", "analyze"])
    provider.provider_id = "fixture"
    provider.analyze.side_effect = AnalysisError("test analysis failure")
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))

    async def exercise() -> None:
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await app.execute_command(f"firmware reverse {image.image_id}")
            empty = str(app.query_one("#reverse-empty", Static).render())
            assert "No firmware reverse loaded" in empty
            text = "\n".join(line.text for line in app.query_one("#command-output", RichLog).lines)
            assert "Reverse starting" in text
            assert "test analysis failure" in text
            assert "Reverse finished" not in text

    asyncio.run(exercise())


def test_firmware_reverse_offline_without_svd_and_rejects_changed_svd(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    workspace, image, svd, _ = review
    provider = Mock(spec_set=["provider_id", "analyze"])
    provider.provider_id = "fixture"
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app._append_output = Mock()
    app.client.request = AsyncMock()

    async def exercise() -> None:
        result = await app._execute_firmware_command(f"firmware reverse {image.image_id}")
        assert result is not None
        assert result["svd_sha256"] is None
        assert result["mmio_mappings"] is None
        assert "SVD" in " ".join(result["limitations"])
        assert any("SVD" in call.args[0] for call in app._append_output.call_args_list)
        await app.execute_command(f'svd read "{svd}"')
        svd.write_text(svd.read_text() + "\n")
        with pytest.raises(AnalysisError, match="local SVD changed"):
            await app._execute_firmware_command(f"firmware reverse {image.image_id}")
        provider.analyze.assert_not_called()
        app.client.request.assert_not_called()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "error", [RpcError(-32000, "target unavailable"), ConnectionError("disconnected")]
)
@pytest.mark.parametrize("stage", ["context", "svd"])
def test_firmware_reverse_when_server_svd_unavailable(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path], error: Exception, stage: str
) -> None:
    workspace, image, _, _ = review
    provider = Mock(spec_set=["provider_id", "analyze"])
    provider.provider_id = "fixture"
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app._append_output = Mock()
    app._connected = True
    app.client.request = AsyncMock(
        side_effect=error if stage == "context" else [_snapshot(), error]
    )

    async def exercise() -> None:
        result = await app._execute_firmware_command(f"firmware reverse {image.image_id}")
        assert result is not None
        assert result["mmio_mappings"] is None
        assert str(error) in " ".join(result["limitations"])
        assert any(str(error) in call.args[0] for call in app._append_output.call_args_list)
        provider.analyze.assert_not_called()

    asyncio.run(exercise())


def test_firmware_reverse_rejects_changed_target_context(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    workspace, image, _, _ = review
    provider = Mock(spec_set=["provider_id", "analyze"])
    provider.provider_id = "fixture"
    first = _snapshot()
    changed = {**first, "context_id": "different"}
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app._append_output = Mock()
    app._connected = True
    app.client.request = AsyncMock(side_effect=[first, {}, changed])

    async def exercise() -> None:
        with pytest.raises(AnalysisError, match="target context changed"):
            await app._execute_firmware_command(f"firmware reverse {image.image_id}")
        provider.analyze.assert_not_called()

    asyncio.run(exercise())


def test_firmware_reverse_uses_connected_target_svd(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    workspace, image, svd, _ = review
    provider = Mock(spec_set=["provider_id", "analyze"])
    provider.provider_id = "fixture"
    device = load_svd_device(svd)
    encoded = json.dumps(device, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(encoded.encode("ascii")).hexdigest()

    async def request(method: str, *args: object, **kwargs: object) -> object:
        if method == "target.context":
            return _snapshot()
        assert method == "svd.correlation_snapshot"
        return {"schema_version": 1, "device": device, "sha256": digest}

    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app._append_output = Mock()
    app._connected = True
    app.client.request = AsyncMock(side_effect=request)

    async def exercise() -> None:
        result = await app._execute_firmware_command(f"firmware reverse {image.image_id}")
        assert result is not None
        assert result["svd_sha256"] == digest
        assert result["mmio_mappings"] == 2
        provider.analyze.assert_not_called()

    asyncio.run(exercise())


def test_reverse_reports_unavailable_naming_rules(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace, image, svd, _ = review
    provider = Mock(spec_set=["provider_id", "analyze"])
    provider.provider_id = "fixture"
    monkeypatch.setattr(
        "silicore_dashboard.app.bundled_skills_directory",
        Mock(side_effect=SkillError("not installed")),
    )
    app = SilicoreDashboardApp(
        "ws://127.0.0.1:1234", firmware_workspace=workspace.root, analysis_provider=provider
    )
    app.client.connect = AsyncMock(side_effect=ConnectionRefusedError("offline"))

    async def exercise() -> None:
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await app.execute_command(f'svd read "{svd}"')
            result = await app._execute_firmware_command(f"firmware reverse {image.image_id}")
            assert result is not None
            assert result["mmio_mappings"] == 2
            app.query_one("#central-tabs", TabbedContent).active = "reverse-tab-image"
            await pilot.pause()
            panel = app.query_one(ReversePanel)
            assert panel._snapshot is not None and panel._snapshot.profile is not None
            assert app.query_one("#reverse-call-tree", Tree).root.children
            assert not app.query_one("#reverse-empty", Static).display
            output = "\n".join(
                line.text for line in app.query_one("#command-output", RichLog).lines
            )
            assert "Hardware naming rules unavailable" in output

    asyncio.run(exercise())


def test_call_tree_marks_cycles_and_unresolved_calls(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    workspace, image, svd, skills = review
    result_path = image.directory / "analysis" / "fixture-v1.json"
    result = json.loads(result_path.read_text())
    result["functions"][1]["calls"] = [
        {"source": 0x08002000, "target": 0x08001000, "target_name": "parent"},
        {"source": 0x08002000, "target": 0x08003000, "target_name": "external"},
    ]
    save_analysis_result(image, "fixture", result)
    snapshot = load_reverse_snapshot(image, "fixture", svd, skills)

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            app.query_one(ReversePanel).show_reverse(snapshot, 0x08001000, "test entry")
            root = app.query_one("#reverse-call-tree", Tree).root.children[0]
            root.expand()
            await pilot.pause()
            root.children[0].expand()
            await pilot.pause()
            labels = [str(node.label) for node in root.children[0].children]
            assert any("[cycle]" in label for label in labels)
            assert any("external" in label for label in labels)

    asyncio.run(exercise())


def test_review_rejects_changed_result_and_symlinked_annotations(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path], tmp_path: Path
) -> None:
    _, image, svd, skills = review
    snapshot = load_reverse_snapshot(image, "fixture", svd, skills)
    result_path = image.directory / "analysis" / "fixture-v1.json"
    result_path.write_text(result_path.read_text() + "\n")
    with pytest.raises(ValueError, match="analysis changed"):
        approve_proposal(snapshot, snapshot.assessments[0], 0)

    snapshot = load_reverse_snapshot(image, "fixture", svd, skills)
    annotation_path = image.directory / "analysis" / "fixture-annotations-v1.json"
    external = tmp_path / "external.json"
    external.write_text("{}")
    annotation_path.symlink_to(external)
    with pytest.raises(ValueError, match="symbolic link"):
        read_annotations(snapshot)
    assert external.read_text() == "{}"


@pytest.mark.parametrize("provider_id", ["angr", "ghidra"])
def test_reverse_view_defaults_to_selected_analysis_provider(
    tmp_path: Path, provider_id: str
) -> None:
    async def exercise() -> None:
        provider = Mock(provider_id=provider_id)
        app = SilicoreDashboardApp(
            "ws://127.0.0.1:1",
            firmware_workspace=tmp_path / "workspace",
            analysis_provider=provider,
        )
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            assert app.query_one("#reverse-provider", Input).value == provider_id

    asyncio.run(exercise())


def test_agent_image_refresh_and_review_before_analysis(tmp_path: Path) -> None:
    async def exercise() -> None:
        workspace = FirmwareWorkspace(tmp_path / "workspace")
        app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            image = _raw_image(workspace, tmp_path)
            call = ToolCall("dump", "firmware_dump_region", {})
            app._show_agent_event(
                AgentPlan(ActionPlan("plan", "context", "", (PlannedAction(call, ""),)))
            )
            app._show_agent_event(
                AgentToolResults(
                    (ToolResult("dump", json.dumps({"result": {"image_id": image.image_id}})),)
                )
            )
            await pilot.pause(0.3)
            selector = app.query_one("#reverse-image", Select)
            assert selector.value == image.image_id
            tabs = app.query_one("#central-tabs", TabbedContent)
            tabs.query_one("ContentTabs").focus()
            await pilot.press("right")
            await pilot.pause()
            assert selector.value == image.image_id
            await app.query_one(ReversePanel)._load()
            await pilot.pause()
            assert "no analysis yet" in str(app.query_one("#reverse-status", Static).render())
            assert app.query_one("#reverse-empty", Static).display
            result = _analysis_result(image, firmware_input_digest(image))
            result["provider"] = "fixture"
            result["limitations"] = ["Memory references were not collected."]
            save_analysis_result(image, "fixture", result)
            app.query_one("#reverse-provider", Input).value = "fixture"
            call = ToolCall("analyze", "firmware_analyze", {"image_id": image.image_id})
            app._show_agent_event(
                AgentPlan(ActionPlan("plan2", "context", "", (PlannedAction(call, ""),)))
            )
            app._show_agent_event(
                AgentToolResults(
                    (ToolResult("analyze", json.dumps({"result": {"image_id": image.image_id}})),)
                )
            )
            await pilot.pause(0.3)
            assert "run firmware reverse" in str(app.query_one("#reverse-status", Static).render())
            assert app.query_one("#reverse-empty", Static).display

    asyncio.run(exercise())


def test_target_svd_review_rejects_changed_snapshot(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    workspace, image, svd, skills = review

    class Requester:
        def __init__(self) -> None:
            self.device = load_svd_device(svd)

        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            if method == "target.context":
                return _snapshot()
            assert method == "svd.correlation_snapshot"
            encoded = json.dumps(
                self.device, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            )
            return {
                "schema_version": 1,
                "device": self.device,
                "sha256": hashlib.sha256(encoded.encode("ascii")).hexdigest(),
            }

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
        requester = Requester()
        async with app.run_test(size=(160, 55)) as pilot:
            panel = app.query_one(ReversePanel)
            panel._client = requester
            panel._journal = lambda: journal
            tabs = app.query_one("#central-tabs", TabbedContent)
            tabs.query_one("ContentTabs").focus()
            await pilot.press("right")
            await pilot.pause()
            app.query_one("#reverse-image", Select).value = image.image_id
            app.query_one("#reverse-provider", Input).value = "fixture"
            app.query_one("#reverse-skills", Input).value = str(skills)
            app.query_one("#reverse-target-svd", Checkbox).value = True
            await panel._load()
            await pilot.pause()
            tabs = app.query_one("#central-tabs", TabbedContent)
            tabs.active = "reverse-tab-peripherals"
            await pilot.pause()
            text = "\n".join(
                line.text for line in app.query_one("#reverse-peripherals-view", RichLog).lines
            )
            assert "GPIOA.MODER" in text
            assert "GPIOA  function=" in text
            tabs.active = "reverse-tab-symbols"
            app.query_one("#reverse-symbol-editor", Collapsible).collapsed = False
            await pilot.pause()
            app.query_one("#reverse-symbol-name", Input).value = "gpio_setup"
            requester.device["name"] = "ChangedDevice"
            button = app.query_one("#reverse-symbol-save", Button)
            button.scroll_visible(animate=False, force=True, immediate=True)
            await pilot.pause()
            assert await pilot.click("#reverse-symbol-save")
            await pilot.pause()
            assert "target context or SVD changed" in str(
                app.query_one("#reverse-status", Static).render()
            )
            assert not (image.directory / "analysis" / "fixture-annotations-v1.json").exists()

    with ContextStore(workspace.root.parent / "target-journal.sqlite") as journal:
        asyncio.run(exercise())


def test_reverse_journal_and_local_names_reopen(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path], tmp_path: Path
) -> None:
    workspace, image, _, _ = review
    database = tmp_path / "journal.sqlite"
    with ContextStore(database) as journal:
        journal.create_session("session", "scripted", _context())
        journal.append(
            "session",
            EntryKind.TOOL_RESULT,
            {
                "call_id": "dump",
                "content": json.dumps({"result": {"image_id": image.image_id}}),
                "is_error": False,
            },
        )
        journal.append("session", EntryKind.ASSISTANT, {"text": "Possible GPIO setup"})

    async def exercise() -> None:
        with ContextStore(database) as journal:
            app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
            async with app.run_test(size=(160, 55)) as pilot:
                panel = app.query_one(ReversePanel)
                panel._journal = lambda: journal
                panel._journal_persistent = True
                tabs = app.query_one("#central-tabs", TabbedContent)
                tabs.query_one("ContentTabs").focus()
                await pilot.press("right")
                await pilot.pause()
                app.query_one("#reverse-image", Select).value = image.image_id
                app.query_one("#reverse-provider", Input).value = "fixture"
                await panel._load()
                await pilot.pause()
                tabs = app.query_one("#central-tabs", TabbedContent)
                assert not app.query("#reverse-tab-agent")
                tabs.active = "reverse-tab-symbols"
                await pilot.pause()
                symbol_editor = app.query_one("#reverse-symbol-editor", Collapsible)
                assert symbol_editor.collapsed
                symbol_editor.collapsed = False
                await pilot.pause()
                app.query_one("#reverse-symbol-name", Input).value = "gpio_setup"
                app.query_one("#reverse-symbol-note", Input).value = "Auditor reviewed agent output"
                await pilot.click("#reverse-symbol-save")
                await pilot.pause()
                assert "Ghidra was not modified" in str(
                    app.query_one("#reverse-status", Static).render()
                )
                assert any(
                    "gpio_setup [auditor;" in str(node.label)
                    for node in app.query_one("#reverse-call-tree", Tree).root.children
                )
            reopened = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
            async with reopened.run_test(size=(160, 55)) as pilot:
                panel = reopened.query_one(ReversePanel)
                panel._journal = lambda: journal
                panel._journal_persistent = True
                tabs = reopened.query_one("#central-tabs", TabbedContent)
                tabs.query_one("ContentTabs").focus()
                await pilot.press("right")
                await pilot.pause()
                reopened.query_one("#reverse-image", Select).value = image.image_id
                reopened.query_one("#reverse-provider", Input).value = "fixture"
                await panel._load()
                await pilot.pause()
                reopened.query_one("#central-tabs", TabbedContent).active = "reverse-tab-symbols"
                await pilot.pause()
                reopened.query_one("#reverse-function-filter", Input).value = "gpio_setup"
                await pilot.pause()
                assert reopened.query_one("#reverse-function", Select).value == 0x08001000
                text = "\n".join(
                    line.text
                    for line in reopened.query_one("#reverse-functions-view", RichLog).lines
                )
                assert "Auditor name: gpio_setup" in text

    asyncio.run(exercise())
    with ContextStore(database) as journal:
        from silicore_dashboard.llm.firmware_evidence import load_firmware_analysis

        _, digest = load_firmware_analysis(image, "fixture")
        symbol = journal.reverse_symbols(image.image_id, digest, "", "")[0]
        assert (symbol.label, symbol.note) == ("gpio_setup", "Auditor reviewed agent output")


def test_agent_conclusions_refresh_without_overwriting_auditor_work(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path], tmp_path: Path
) -> None:
    workspace, image, svd, _ = review
    snapshot = load_reverse_snapshot(image, "fixture", svd, None)
    assert snapshot.svd_model_sha256
    database = tmp_path / "conclusions.sqlite"

    async def exercise() -> None:
        with ContextStore(database) as journal:
            journal.create_session("session", "local-model", _context())
            app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
            async with app.run_test(size=(160, 55)) as pilot:
                panel = app.query_one(ReversePanel)
                panel._journal = lambda: journal
                tabs = app.query_one("#central-tabs", TabbedContent)
                tabs.query_one("ContentTabs").focus()
                await pilot.press("right")
                await pilot.pause()
                app.query_one("#reverse-image", Select).value = image.image_id
                app.query_one("#reverse-provider", Input).value = "fixture"
                app.query_one("#reverse-svd", Input).value = str(svd)
                await panel._load()
                await pilot.pause()
                tabs = app.query_one("#central-tabs", TabbedContent)
                tabs.active = "reverse-tab-symbols"
                app.query_one("#reverse-symbol-name", Input).value = "unfinished auditor name"
                base = FirmwareConclusionDraft(
                    image.image_id,
                    snapshot.result_sha256,
                    snapshot.svd_model_sha256 or "",
                    "function",
                    "0x8001000",
                    "Possibly sets output",
                    "medium",
                    "Two writes to GPIOA",
                    "gpio_setup",
                )
                journal.save_firmware_conclusion("session", _context().context_id, base)
                journal.save_firmware_conclusion(
                    "session",
                    _context().context_id,
                    replace(base, summary="Possibly clears output", confidence="low"),
                )
                journal.save_firmware_conclusion(
                    "session",
                    _context().context_id,
                    replace(
                        base,
                        entity_kind="peripheral",
                        entity_id="GPIOA",
                        summary="GPIOA might be configured",
                        suggested_name="",
                    ),
                )
                journal.save_firmware_conclusion(
                    "session",
                    _context().context_id,
                    replace(
                        base,
                        entity_kind="peripheral",
                        entity_id="GPIOA",
                        summary="From another SVD",
                        suggested_name="",
                        svd_sha256="b" * 64,
                    ),
                )
                call = ToolCall("record", "firmware_record_conclusion", {})
                app._show_agent_event(
                    AgentPlan(ActionPlan("plan", "context", "", (PlannedAction(call, ""),)))
                )
                app._show_agent_event(
                    AgentToolResults(
                        (
                            ToolResult(
                                "record", json.dumps({"result": {"image_id": image.image_id}})
                            ),
                        )
                    )
                )
                await pilot.pause()
                assert tabs.active == "reverse-tab-symbols"
                assert (
                    app.query_one("#reverse-symbol-name", Input).value == "unfinished auditor name"
                )
                text = "\n".join(
                    line.text for line in app.query_one("#reverse-functions-view", RichLog).lines
                )
                assert "Possibly sets output" in text and "Possibly clears output" in text
                assert "[latest]" in text and "[history]" in text
                assert "Suggested name (unapproved): gpio_setup" in text
                assert "loaded snapshot" in text and "provider=local-model" in text
                tabs.active = "reverse-tab-peripherals"
                await pilot.pause()
                text = "\n".join(
                    line.text for line in app.query_one("#reverse-peripherals-view", RichLog).lines
                )
                assert "GPIOA might be configured" in text and "loaded snapshot" in text
                assert "From another SVD" in text and "different or unloaded SVD" in text
            assert (
                journal.reverse_symbols(
                    image.image_id, snapshot.result_sha256, snapshot.svd_sha256 or "", ""
                )
                == ()
            )
        with ContextStore(database) as journal:
            assert len(journal.firmware_conclusions(image.image_id, snapshot.result_sha256)) == 4

    asyncio.run(exercise())


def test_dashboard_reverse_tabs_and_filter_offline(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path], tmp_path: Path
) -> None:
    workspace, image, svd, skills = review

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            screen = app.screen
            tabs = screen.query_one("#central-tabs", TabbedContent)
            assert tabs.active == "central-output"
            tabs.query_one("ContentTabs").focus()
            await pilot.press("right")
            await pilot.pause()
            assert app.screen is screen and tabs.active == "reverse-tab-image"
            screen.query_one("#reverse-image", Select).value = image.image_id
            screen.query_one("#reverse-provider", Input).value = "fixture"
            screen.query_one("#reverse-svd", Input).value = str(svd)
            screen.query_one("#reverse-skills", Input).value = str(skills)
            await app.query_one(ReversePanel)._load()
            await pilot.pause()
            assert "Loaded" in str(screen.query_one("#reverse-status", Static).render())
            tabs.active = "reverse-tab-symbols"
            await pilot.pause()
            lines = screen.query_one("#reverse-functions-view", RichLog).lines
            text = "\n".join(line.text for line in lines)
            assert "mov r0, 1" in text
            assert "helper" in text
            assert "block 0x8001000-0x8001004" in text
            screen.query_one("#reverse-function-filter", Input).value = "other"
            await pilot.pause()
            assert screen.query_one("#reverse-function", Select).value == 0x08002000
            assert "1 / 2" in str(screen.query_one("#reverse-function-count", Static).render())
            text = "\n".join(
                line.text for line in screen.query_one("#reverse-functions-view", RichLog).lines
            )
            assert "bx lr" in text and "mov r0" not in text
            screen.query_one("#reverse-function-filter", Input).focus()
            await pilot.press("enter")
            assert screen.query_one("#reverse-function-filter", Input).value == "other"
            assert screen.query_one("#command", Input).value == ""
            for removed in ("registers", "evidence", "proposals", "approved", "agent"):
                assert not screen.query(f"#reverse-tab-{removed}")
            tabs.active = "reverse-tab-peripherals"
            await pilot.pause()
            text = "\n".join(
                line.text for line in screen.query_one("#reverse-peripherals-view", RichLog).lines
            )
            assert "GPIOA.MODER" in text
            assert "GPIOA.OTYPER" in text
            command = screen.query_one("#command", Input)
            command.value = "history"
            command.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert tabs.active == "central-output"
            assert "Command history" in "\n".join(
                line.text for line in screen.query_one("#command-output", RichLog).lines
            )
            tabs.query_one("ContentTabs").focus()
            await pilot.press("right", "right", "right")
            assert tabs.active == "reverse-tab-peripherals"
            app._append_output("Output remains available during reverse review")
            tabs.query_one("ContentTabs").focus()
            await pilot.press("left", "left", "left")
            assert tabs.active == "central-output"
            await pilot.pause()
            assert "Output remains available" in "\n".join(
                line.text for line in screen.query_one("#command-output", RichLog).lines
            )
            await pilot.press("right")
            assert tabs.active == "reverse-tab-image"
            screen.query_one("#reverse-settings", Collapsible).collapsed = False
            await pilot.pause()
            screen.query_one("#reverse-provider", Input).value = "missing"
            await app.query_one(ReversePanel)._load()
            await pilot.pause()
            assert "no analysis yet" in str(screen.query_one("#reverse-status", Static).render())

    asyncio.run(exercise())


def test_devices_tab_retains_registers_with_many_references(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    workspace, image, svd, _ = review
    result_path = image.directory / "analysis" / "fixture-v1.json"
    result = json.loads(result_path.read_text())
    result["functions"][0]["memory_references"].extend(
        {"source": 0x08001000, "target": 0x50000000 + i, "kind": "READ"} for i in range(105)
    )
    save_analysis_result(image, "fixture", result)

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
        async with app.run_test(size=(160, 55)) as pilot:
            tabs = app.query_one("#central-tabs", TabbedContent)
            tabs.query_one("ContentTabs").focus()
            await pilot.press("right")
            await pilot.pause()
            app.screen.query_one("#reverse-image", Select).value = image.image_id
            app.screen.query_one("#reverse-provider", Input).value = "fixture"
            app.screen.query_one("#reverse-svd", Input).value = str(svd)
            await app.query_one(ReversePanel)._load()
            await pilot.pause()
            assert "Loaded" in str(app.screen.query_one("#reverse-status", Static).render())
            app.query_one("#central-tabs", TabbedContent).active = "reverse-tab-peripherals"
            await pilot.pause()
            text = "\n".join(
                line.text for line in app.query_one("#reverse-peripherals-view", RichLog).lines
            )
            assert "GPIOA.MODER" in text
            assert "GPIOA.OTYPER" in text

    asyncio.run(exercise())


def test_compact_dashboard_firmware_tab_refreshes_and_replaces_action_row(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    workspace, image, svd, _ = review

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            tabs = app.query_one("#central-tabs", TabbedContent)
            tabs.query_one("ContentTabs").focus()
            await pilot.press("right")
            await pilot.pause()
            assert tabs.active == "reverse-tab-image"
            assert not app.query("#dump-actions")
            assert not app.query("#dump-select")
            assert not app.query("#send-dump")
            assert not app.query("#reverse-open")
            app.query_one("#reverse-image", Select).value = image.image_id
            assert not app.query("#reverse-load")
            assert app.query_one("#reverse-call-tree", Tree)
            assert app.query_one("#output-column").region.height >= 16
            assert app.query_one("#output-column").region.width >= 76
            app.query_one("#reverse-provider", Input).value = "fixture"
            app.query_one("#reverse-svd", Input).value = str(svd)
            await app.query_one(ReversePanel)._load()
            await pilot.pause()
            assert "Loaded" in str(app.query_one("#reverse-status", Static).render())
            tabs.query_one("ContentTabs").focus()
            await pilot.press("right")
            await pilot.pause(0.3)
            assert tabs.active == "reverse-tab-symbols"
            symbol_tab = app.query_one("#reverse-tab-symbols")
            assert not app.query("#reverse-tab-functions")
            assert symbol_tab.query_one("#reverse-function-filter", Input)
            assert symbol_tab.query_one("#reverse-symbol-save", Button)
            details = app.query_one("#reverse-functions-view", RichLog)
            viewport = app.query_one("#panels").scrollable_content_region
            pane = symbol_tab.scrollable_content_region
            assert details.region.intersection(viewport).intersection(pane).height >= 3
            assert "mov r0, 1" in "\n".join(line.text for line in details.lines)
            tabs.active = "reverse-tab-peripherals"
            await pilot.pause()
            assert "GPIOA.MODER" in "\n".join(
                line.text for line in app.query_one("#reverse-peripherals-view", RichLog).lines
            )
            await pilot.resize_terminal(160, 55)
            await pilot.pause()
            assert not app.default_screen.has_class("compact")

    asyncio.run(exercise())
