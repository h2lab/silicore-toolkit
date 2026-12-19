# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Offline firmware reverse review and annotation workflow."""

import asyncio
import json
from pathlib import Path

import pytest
from textual.widgets import Button, Collapsible, Input, RichLog, Select, Static, TabbedContent

from silicore_dashboard.analysis import save_analysis_result
from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.firmware import FirmwareImage, FirmwareWorkspace, firmware_input_digest
from silicore_dashboard.reverse import (
    approve_proposal,
    export_annotations,
    load_reverse_snapshot,
    read_annotations,
    remove_annotation,
)
from test_analysis import _analysis_result, _raw_image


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
    skills = Path(__file__).resolve().parents[1] / "skills"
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


def test_dashboard_reverse_tabs_filter_and_approve_offline(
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
            await pilot.click("#reverse-open")
            await pilot.pause()
            assert app.screen is screen and tabs.active == "reverse-tab-image"
            screen.query_one("#reverse-image", Select).value = image.image_id
            screen.query_one("#reverse-provider", Input).value = "fixture"
            screen.query_one("#reverse-svd", Input).value = str(svd)
            screen.query_one("#reverse-skills", Input).value = str(skills)
            await pilot.click("#reverse-load")
            await pilot.pause()
            assert "Loaded" in str(screen.query_one("#reverse-status", Static).render())
            tabs.active = "reverse-tab-functions"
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
            screen.query_one("#reverse-function-filter", Input).value = "0x8001000"
            await pilot.pause()
            await pilot.click("#reverse-function-evidence")
            await pilot.pause()
            assert tabs.active == "reverse-tab-evidence"
            assert "2 entries" in str(screen.query_one("#reverse-evidence-count", Static).render())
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
            await pilot.press("right", "right", "right", "right", "right")
            assert tabs.active == "reverse-tab-evidence"
            app._append_output("Output remains available during reverse review")
            tabs.query_one("ContentTabs").focus()
            await pilot.press("left", "left", "left", "left", "left")
            assert tabs.active == "central-output"
            await pilot.pause()
            assert "Output remains available" in "\n".join(
                line.text for line in screen.query_one("#command-output", RichLog).lines
            )
            await pilot.press("right", "right", "right", "right", "right", "right")
            assert tabs.active == "reverse-tab-proposals"
            await pilot.pause()
            screen.query_one("#reverse-proposal", Select).value = 0
            await pilot.click("#reverse-approve")
            await pilot.pause()
            assert "saved locally" in str(screen.query_one("#reverse-status", Static).render())
            tabs.query_one("ContentTabs").focus()
            await pilot.press("right")
            assert tabs.active == "reverse-tab-approved"
            await pilot.pause()
            screen.query_one("#reverse-export-path", Input).value = str(tmp_path / "export.json")
            await pilot.click("#reverse-export")
            await pilot.pause()
            assert (
                json.loads((tmp_path / "export.json").read_text())["annotations"][0]["applied_name"]
                == "configure_gpioa"
            )
            tabs.query_one("ContentTabs").focus()
            await pilot.press("left", "left", "left", "left", "left", "left")
            assert tabs.active == "reverse-tab-image"
            screen.query_one("#reverse-settings", Collapsible).collapsed = False
            await pilot.pause()
            screen.query_one("#reverse-provider", Input).value = "missing"
            await pilot.click("#reverse-load")
            await pilot.pause()
            tabs.query_one("ContentTabs").focus()
            await pilot.press("right", "right", "right", "right", "right")
            assert tabs.active == "reverse-tab-proposals"
            await pilot.pause()
            await pilot.click("#reverse-approve")
            await pilot.pause()
            assert "load" in str(screen.query_one("#reverse-status", Static).render()).lower()

    asyncio.run(exercise())


def test_evidence_filter_and_pagination(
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
            await pilot.click("#reverse-open")
            await pilot.pause()
            app.screen.query_one("#reverse-image", Select).value = image.image_id
            app.screen.query_one("#reverse-provider", Input).value = "fixture"
            app.screen.query_one("#reverse-svd", Input).value = str(svd)
            await pilot.click("#reverse-load")
            await pilot.pause()
            assert "Loaded" in str(app.screen.query_one("#reverse-status", Static).render())
            app.query_one("#central-tabs", TabbedContent).active = "reverse-tab-evidence"
            await pilot.pause()
            assert "107 entries" in str(app.query_one("#reverse-evidence-count", Static).render())
            assert not app.query_one("#reverse-evidence-next", Button).disabled
            await pilot.click("#reverse-evidence-next")
            assert "page 2/2" in str(app.query_one("#reverse-evidence-count", Static).render())
            app.query_one("#reverse-evidence-filter", Input).value = "0x50000068"
            await pilot.pause()
            assert "1 entries · page 1/1" in str(
                app.query_one("#reverse-evidence-count", Static).render()
            )
            assert app.query_one("#reverse-evidence-next", Button).disabled

    asyncio.run(exercise())


def test_compact_dashboard_opens_central_firmware_tab(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    workspace, image, svd, _ = review

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.click("#reverse-open")
            await pilot.pause()
            assert app.query_one("#central-tabs", TabbedContent).active == "reverse-tab-image"
            assert app.query_one("#reverse-load", Button).region.width > 0
            assert app.query_one("#output-column").region.height >= 16
            assert app.query_one("#output-column").region.width >= 76
            app.query_one("#reverse-image", Select).value = image.image_id
            app.query_one("#reverse-provider", Input).value = "fixture"
            app.query_one("#reverse-svd", Input).value = str(svd)
            app.query_one("#reverse-load", Button).focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert "Loaded" in str(app.query_one("#reverse-status", Static).render())
            tabs = app.query_one("#central-tabs", TabbedContent)
            tabs.query_one("ContentTabs").focus()
            await pilot.press("right")
            await pilot.pause()
            assert tabs.active == "reverse-tab-functions"
            details = app.query_one("#reverse-functions-view", RichLog)
            viewport = app.query_one("#panels").scrollable_content_region
            pane = app.query_one("#reverse-tab-functions").scrollable_content_region
            assert details.region.intersection(viewport).intersection(pane).height >= 3
            assert "mov r0, 1" in "\n".join(line.text for line in details.lines)
            assert await pilot.click("#reverse-function-evidence")
            await pilot.pause()
            assert tabs.active == "reverse-tab-evidence"
            assert "2 entries" in str(app.query_one("#reverse-evidence-count", Static).render())
            await pilot.resize_terminal(160, 55)
            await pilot.pause()
            assert not app.default_screen.has_class("compact")

    asyncio.run(exercise())
