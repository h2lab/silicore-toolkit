# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Project executable associations with saved firmware and analysis."""

import asyncio
from dataclasses import replace
import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from textual.widgets import Button, Collapsible, RichLog, Select, TabbedContent

from silicore_audit import store
from silicore_dashboard.analysis import save_analysis_result
from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.audit_report import make_report, write_report
from silicore_dashboard.firmware import FirmwareWorkspace, firmware_input_digest
from silicore_dashboard.llm.store import ContextStore
from silicore_dashboard.llm.project.details import project_details
from silicore_dashboard.project import load_project
from silicore_dashboard.product_audit import _tools
from silicore_dashboard.projects import Projects
from test_analysis import _analysis_result
from test_audit import FakeRpc, _responses
from test_firmware import _minimal_elf
from test_project import FakeProjectRpc, _make_project


def test_project_firmware_associations_survive_reload_and_detect_stale_inputs(
    tmp_path: Path,
) -> None:
    root = tmp_path / "source"
    _make_project(root)
    elf = "output/build/camelot_private/hello.elf"
    kernel = "output/build/camelot_private/sentry-kernel.elf"
    (root / elf).write_bytes(_minimal_elf())
    (root / kernel).write_bytes(_minimal_elf())
    loaded = asyncio.run(load_project(FakeProjectRpc(), root, "camelot"))
    projects = Projects(tmp_path / "projects")
    app = SilicoreDashboardApp("ws://127.0.0.1:1")
    app._append_output = Mock()
    app._projects = projects
    app._audit.set_project(loaded)

    async def workflow() -> None:
        await app._manage_project(["--create", "device", "1"])
        workspace = FirmwareWorkspace(projects.root / "device" / "firmware")
        image = workspace.import_image(root / elf)
        duplicate = workspace.import_image(root / elf)
        analysis = _analysis_result(image, firmware_input_digest(image))
        save_analysis_result(image, "ghidra", analysis)
        inventory = json.loads(await app._manage_project(["--firmware"]))
        entry = next(item for item in inventory["executables"] if item["path"] == elf)
        assert entry["component"] == "hello"
        assert set(entry["matching_images"]) == {image.image_id, duplicate.image_id}
        assert entry["local_status"] == "current"
        link = json.loads(
            await app._manage_project(
                ["--firmware-link", "application", "hello", elf, image.image_id, "ghidra"]
            )
        )
        assert link["artifact_sha256"] == firmware_input_digest(image)
        assert link["analysis_sha256"]
        assert link["local_status"] == "current"
        with pytest.raises(ValueError, match="declared executable"):
            await app._manage_project(
                ["--firmware-link", "application", "sample_c_app", elf, image.image_id]
            )
        with pytest.raises(ValueError, match="digest"):
            await app._manage_project(
                [
                    "--firmware-link",
                    "application",
                    "sample_c_app",
                    "output/build/camelot_private/sample-c-app.elf",
                    image.image_id,
                ]
            )
        with pytest.raises(ValueError, match="cannot load firmware analysis"):
            await app._manage_project(
                ["--firmware-link", "application", "hello", elf, duplicate.image_id, "ghidra"]
            )

        reopened = SilicoreDashboardApp("ws://127.0.0.1:1")
        reopened._append_output = Mock()
        reopened._projects = projects
        reopened.client.request = Mock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
        await reopened._manage_project(["--load", "device"])
        inventory = json.loads(await reopened._manage_project(["--firmware"]))
        assert inventory["links"][0]["status"] == "current"
        assert inventory["links"][0]["analysis_status"] == "current"
        (root / elf).write_bytes(b"changed")
        analysis["program"]["name"] = "new analysis"  # type: ignore[index]
        save_analysis_result(image, "ghidra", analysis)
        inventory = json.loads(await reopened._manage_project(["--firmware"]))
        assert inventory["links"][0]["local_status"] == "changed"
        assert inventory["links"][0]["status"] == "stale_artifact"
        assert inventory["links"][0]["analysis_status"] == "changed"
        (root / elf).unlink()
        inventory = json.loads(await reopened._manage_project(["--firmware"]))
        assert inventory["links"][0]["local_status"] == "missing"
        (root / elf).symlink_to(tmp_path / "outside.elf")
        (tmp_path / "outside.elf").write_bytes(_minimal_elf())
        inventory = json.loads(await reopened._manage_project(["--firmware"]))
        assert inventory["links"][0]["local_status"] == "unavailable"
        image.directory.rename(tmp_path / "archived-image")
        inventory = json.loads(await reopened._manage_project(["--firmware"]))
        assert inventory["links"][0]["status"] == "missing_image"
        assert inventory["links"][0]["image_id"] == image.image_id
        assert any(
            item["path"] == elf and duplicate.image_id in item["matching_images"]
            for item in inventory["executables"]
        )
        await reopened.execute_command("project --firmware")
        assert json.loads(reopened._append_output.call_args.args[0])["project"] == "device"
        saved = reopened._saved_project
        context = app._audit.project
        assert saved is not None and context is not None
        projects.update(saved, replace(context, loaded_at="later"))
        with pytest.raises(ValueError, match="project context changed"):
            await reopened._manage_project(["--firmware"])
        await reopened._manage_project(["--load", "device"])
        inventory = json.loads(await reopened._manage_project(["--firmware"]))
        assert inventory["links"][0]["status"] == "missing_image"
        reopened.client.request.assert_not_called()  # type: ignore[attr-defined]

    asyncio.run(workflow())


def test_project_firmware_product_evidence_offline_and_stale(tmp_path: Path) -> None:
    root = tmp_path / "source"
    _make_project(root)
    elf = "output/build/camelot_private/hello.elf"
    (root / elf).write_bytes(_minimal_elf())
    loaded = asyncio.run(load_project(FakeProjectRpc(), root, "camelot"))
    projects = Projects(tmp_path / "projects")

    async def workflow() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1")
        app._append_output = Mock()
        app._projects = projects
        app._audit.set_project(loaded)
        await app._manage_project(["--create", "device", "1"])
        image = FirmwareWorkspace(projects.root / "device" / "firmware").import_image(root / elf)
        analysis = _analysis_result(image, firmware_input_digest(image))
        save_analysis_result(image, "ghidra", analysis)
        args = ["application", "hello", elf, image.image_id]
        link = json.loads(await app._manage_project(["--firmware-link", *args, "ghidra"]))
        image_link = json.loads(await app._manage_project(["--firmware-link", *args]))

        reopened = SilicoreDashboardApp("ws://127.0.0.1:1")
        reopened._append_output = Mock()
        reopened._projects = projects
        reopened.client.request = Mock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
        await reopened._manage_project(["--load", "device"])
        assert reopened._audit.project is None
        saved = reopened._saved_project
        assert saved is not None
        first = project_details(None, "firmware_links", 0, 1, saved_project=saved)
        second = project_details(None, "firmware_links", 1, 1, saved_project=saved)
        assert first["total"] == 2 and first["has_more"] is True
        assert first["items"][0]["id"] == link["id"]
        assert second["items"][0]["id"] == image_link["id"]
        assert "not authorized" in project_details(None, "source_roots", 0, 1)["unavailable_reason"]

        async def attach(number: int) -> str:
            return await reopened._execute_product_command(
                f"audit product attach project-firmware {number}",
                ["attach", "project-firmware", str(number)],
            )

        await attach(link["id"])
        await attach(image_link["id"])
        evidence = json.loads(
            await reopened._execute_product_command("audit product evidence", ["evidence"])
        )
        action = evidence["1"]["action"]
        assert action["kind"] == "analysis"
        assert f"link {link['id']}" in action["source"]
        assert action["project_name"] == "device"
        assert action["project_link_id"] == link["id"]
        assert action["artifacts"] == [
            {
                "component": "hello",
                "reference": f"project ELF: {elf}",
                "sha256": link["artifact_sha256"],
            },
            {
                "component": "hello",
                "reference": f"firmware image: {image.image_id}",
                "sha256": link["artifact_sha256"],
            },
            {"component": "hello", "reference": "ghidra result", "sha256": link["analysis_sha256"]},
        ]
        assert evidence["2"]["action"]["kind"] == "firmware"
        shared = _tools(store.load(saved.database))(
            "audit_evidence", {"requirement": "analysis", "offset": 0}
        )
        assert shared["items"][0]["project_firmware"] == {
            "project": "device",
            "link_id": link["id"],
            "status": "historical; revalidate before use",
        }
        report = tmp_path / "product.json"
        await reopened._execute_product_command(
            f"audit product report {report}", ["report", str(report)]
        )
        assert json.loads(report.read_text())["history"][0]["action"] == action
        reloaded = SilicoreDashboardApp("ws://127.0.0.1:1")
        reloaded._append_output = Mock()
        reloaded._projects = projects
        await reloaded._manage_project(["--load", "device"])
        persisted = json.loads(await reloaded._execute_product_command("evidence", ["evidence"]))
        assert persisted == evidence
        with pytest.raises(ValueError, match="unknown project firmware link"):
            await attach(999)
        analysis["program"]["name"] = "changed"  # type: ignore[index]
        save_analysis_result(image, "ghidra", analysis)
        with pytest.raises(ValueError, match="analysis is not current: changed"):
            await attach(link["id"])
        (image.directory / "analysis" / "ghidra-v1.json").unlink()
        with pytest.raises(ValueError, match="analysis is not current: unavailable"):
            await attach(link["id"])
        (root / elf).write_bytes(b"changed")
        with pytest.raises(ValueError, match="not current: stale_artifact"):
            await attach(image_link["id"])
        page = project_details(None, "firmware_links", 0, 1, saved_project=saved)
        assert page["items"][0]["status"] == "stale_artifact"
        image.directory.rename(tmp_path / "archived-image")
        with pytest.raises(ValueError, match="not current: missing_image"):
            await attach(image_link["id"])
        context = app._audit.project
        assert context is not None
        projects.update(saved, replace(context, loaded_at="later"))
        with pytest.raises(ValueError, match="project context changed"):
            project_details(None, "firmware_links", 0, 1, saved_project=saved)
        with pytest.raises(ValueError, match="project context changed"):
            await attach(image_link["id"])
        reopened.client.request.assert_not_called()  # type: ignore[attr-defined]

    asyncio.run(workflow())


def test_project_firmware_evidence_pdf_preserves_link(tmp_path: Path) -> None:
    pytest.importorskip("reportlab")
    pypdf = pytest.importorskip("pypdf")
    from silicore_audit.model import AuditArtifact, AuditProject, ProjectFirmwareEvidence
    from silicore_audit.report import export

    evidence = ProjectFirmwareEvidence(
        "analysis",
        "project device, link 7, application/hello",
        (
            AuditArtifact("hello", "project ELF: hello.elf", "a" * 64),
            AuditArtifact("hello", "firmware image: image-1", "a" * 64),
            AuditArtifact("hello", "ghidra result", "b" * 64),
        ),
        "Historical association; target identity not verified.",
        "device",
        7,
    )
    path = tmp_path / "report.pdf"
    export(path, AuditProject("device", "1").append(evidence))
    text = "\n".join(page.extract_text() for page in pypdf.PdfReader(path).pages)
    assert "hello.elf" in text
    assert "image-1" in text
    assert "ghidra result" in text
    assert "project_link_id" in text


def test_project_firmware_link_from_form_and_dossier(tmp_path: Path) -> None:
    root = tmp_path / "source"
    _make_project(root)
    elf = "output/build/camelot_private/hello.elf"
    (root / elf).write_bytes(_minimal_elf())
    loaded = asyncio.run(load_project(FakeProjectRpc(), root, "camelot"))
    projects = Projects(tmp_path / "projects")

    async def workflow() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1")
        app._projects = projects
        app._audit.set_project(loaded)
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await app._manage_project(["--create", "device", "1"])
            image = FirmwareWorkspace(projects.root / "device" / "firmware").import_image(
                root / elf
            )
            with ContextStore(projects.root / "device" / "project.sqlite") as journal:
                responses = _responses()
                responses["svd.peripherals"] = {
                    "loaded": True,
                    "device": "Device",
                    "peripherals": [],
                }
                snapshot = (
                    await app._audit.refresh(FakeRpc(responses), detailed_svd=True)
                ).to_json()
                journal.start_audit("Review", snapshot)
                app._audit_journal = journal
                app.query_one("#central-tabs", TabbedContent).active = "project-tab"
                app.query_one("#project-firmware-section", Collapsible).collapsed = False
                await pilot.pause()
                for selector in ("#project-firmware-refresh", "#project-firmware-link"):
                    if selector.endswith("link"):
                        app.query_one("#project-firmware-elf", Select).value = json.dumps(
                            ["application", "hello", elf]
                        )
                        app.query_one("#project-firmware-image", Select).value = image.image_id
                    button = app.query_one(selector, Button)
                    button.scroll_visible(animate=False, force=True, immediate=True)
                    await pilot.pause(0.1)
                    assert await pilot.click(selector)
                    await pilot.pause(0.2)
                app.query_one("#project-firmware-saved", Select).value = "1"
                button = app.query_one("#project-firmware-attach", Button)
                button.scroll_visible(animate=False, force=True, immediate=True)
                await pilot.pause(0.1)
                assert await pilot.click("#project-firmware-attach")
                await pilot.pause(0.2)
                data = "\n".join(
                    line.text for line in app.query_one("#project-firmware-view", RichLog).lines
                )
                assert image.image_id in data
                assert "current" in data
                metadata, events = journal.read_audit()
                links = [
                    event["payload"]["data"]["project_firmware"]
                    for event in events
                    if event["kind"] == "manual_result"
                    and "project_firmware" in event["payload"]["data"]
                ]
                assert len(links) == 1
                assert links[0]["image_id"] == image.image_id
                assert any(
                    event["kind"] == "manual_result"
                    and event["payload"]["data"]
                    .get("product_audit", {})
                    .get("record", {})
                    .get("action", {})
                    .get("kind")
                    == "firmware"
                    for event in events
                )
                report = make_report(metadata, events, None)
                write_report(tmp_path / "report.json", report)
                journal.stop_audit({})
                app._audit_journal = None

    asyncio.run(workflow())
