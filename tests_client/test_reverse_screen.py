# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Offline firmware reverse review and annotation workflow."""

import asyncio
import json
from pathlib import Path

import pytest
from textual.app import App
from textual.widgets import Input, RichLog, Select, Static, TabbedContent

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
from silicore_dashboard.reverse_screen import ReverseScreen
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
        }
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


def test_review_screen_displays_and_approves_offline(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path], tmp_path: Path
) -> None:
    workspace, image, svd, skills = review

    class TestApp(App[None]):
        def on_mount(self) -> None:
            self.push_screen(ReverseScreen(workspace, skills))

    async def exercise() -> None:
        app = TestApp()
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            screen = app.screen
            screen.query_one("#reverse-image", Select).value = image.image_id
            screen.query_one("#reverse-provider", Input).value = "fixture"
            screen.query_one("#reverse-svd", Input).value = str(svd)
            await pilot.click("#reverse-load")
            await pilot.pause()
            assert "Loaded" in str(screen.query_one("#reverse-status", Static).render())
            screen.query_one("#reverse-tabs", TabbedContent).active = "reverse-tab-functions"
            await pilot.pause()
            lines = screen.query_one("#reverse-functions-view", RichLog).lines
            text = "\n".join(line.text for line in lines)
            assert "mov r0, 1" in text
            assert "helper" in text
            assert "block 0x8001000-0x8001004" in text
            screen.query_one("#reverse-proposal", Select).value = 0
            await pilot.click("#reverse-approve")
            await pilot.pause()
            assert "saved locally" in str(screen.query_one("#reverse-status", Static).render())
            screen.query_one("#reverse-export-path", Input).value = str(tmp_path / "export.json")
            await pilot.click("#reverse-export")
            await pilot.pause()
            assert (
                json.loads((tmp_path / "export.json").read_text())["annotations"][0]["applied_name"]
                == "configure_gpioa"
            )
            screen.query_one("#reverse-provider", Input).value = "missing"
            await pilot.click("#reverse-load")
            await pilot.pause()
            await pilot.click("#reverse-approve")
            await pilot.pause()
            assert "load" in str(screen.query_one("#reverse-status", Static).render()).lower()

    asyncio.run(exercise())


def test_dashboard_opens_reverse_review_offline(
    review: tuple[FirmwareWorkspace, FirmwareImage, Path, Path],
) -> None:
    workspace, image, _, _ = review

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=workspace.root)
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.click("#reverse-open")
            await pilot.pause()
            assert isinstance(app.screen, ReverseScreen)
            app.screen.query_one("#reverse-image", Select).value = image.image_id
            app.screen.query_one("#reverse-provider", Input).value = "fixture"
            await pilot.click("#reverse-load")
            await pilot.pause()
            assert "Loaded" in str(app.screen.query_one("#reverse-status", Static).render())

    asyncio.run(exercise())
