# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Project executable associations with saved firmware and analysis."""

import asyncio
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
from threading import Event
from unittest.mock import Mock

from elftools.elf.elffile import ELFFile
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
)

from silicore_audit import store
from silicore_audit.model import ElfAnalysisEvidence
from silicore_dashboard.analysis import save_analysis_result
from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.audit import ProjectContext
from silicore_dashboard.audit_report import make_report, write_report
from silicore_dashboard.firmware import FirmwareImage, FirmwareWorkspace, firmware_input_digest
from silicore_dashboard.camelot import project_camelot_exchange
from silicore_dashboard.llm.store import ContextStore, StoreError
from silicore_dashboard.llm.project.details import project_details
from silicore_dashboard.project import load_project
from silicore_dashboard.product_audit import _tools
from silicore_dashboard.project_firmware import link_project_firmware, project_firmware_functions
from silicore_dashboard.projects import Projects
from silicore_dashboard.reverse_screen import ReversePanel
from test_analysis import _analysis_result
from test_audit import FakeRpc, _responses
from test_firmware import _minimal_elf
from test_project import KCONFIG, FakeProjectRpc, _make_project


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


@pytest.mark.parametrize("scenario", ["match", "ram_mismatch", "size_mismatch", "duplicate"])
def test_camelot_exchange_compares_selected_build_artifacts(tmp_path: Path, scenario: str) -> None:
    if shutil.which("gcc") is None:
        pytest.skip("gcc is required")
    root = tmp_path / "source"
    _make_project(root)
    elf_path = "output/build/camelot_private/sample-c-app.elf"
    source = root / "exchange.c"
    source.write_text(
        '__attribute__((section(".svcexchange"), used)) char exchange[128];\n'
        '__asm__(".globl _s_svcexchange\\n.set _s_svcexchange,exchange\\n'
        '.globl _e_svcexchange\\n.set _e_svcexchange,exchange+128\\n");\n'
        "int main(void) { return 0; }\n"
    )
    subprocess.run(["gcc", "-no-pie", str(source), "-o", str(root / elf_path)], check=True)
    with (root / elf_path).open("rb") as stream:
        start = int(ELFFile(stream).get_section_by_name(".svcexchange")["sh_addr"])
    ram_start = start + 64 if scenario == "ram_mismatch" else start
    region = {
        "name": "sample-c-app",
        "type": "ram",
        "start_address": hex(ram_start),
        "size": "0x200",
    }
    layout_path = root / "output/build/camelot_private/layout.json"
    layout_path.write_text(
        json.dumps({"regions": [region, region] if scenario == "duplicate" else [region]})
    )
    config_path = root / KCONFIG
    config_path.write_text(
        json.dumps(
            {"CONFIG_SVC_EXCHANGE_AREA_LEN": "256" if scenario == "size_mismatch" else "128"}
        )
    )
    loaded = asyncio.run(load_project(FakeProjectRpc(chunk_size=65536), root, "camelot"))
    projects = Projects(tmp_path / "projects")
    saved = projects.create("device", "1", ProjectContext.from_loaded(loaded, "now"))
    image = FirmwareWorkspace(saved.firmware).import_image(root / elf_path)
    save_analysis_result(image, "ghidra", _analysis_result(image, firmware_input_digest(image)))
    link = link_project_firmware(
        saved, "application", "sample_c_app", elf_path, image.image_id, "ghidra"
    )
    link_id = link["id"]
    assert isinstance(link_id, int)
    if scenario == "duplicate":
        with pytest.raises(ValueError, match="exactly one RAM region"):
            project_camelot_exchange(saved, link_id, "sample-c-app")
        return
    result = project_camelot_exchange(projects.load("device"), link_id, "sample-c-app")
    assert result["component"] == "sample_c_app"
    assert result["layout_task"] == "sample-c-app"
    assert result["exchange"] == {"start": start, "end": start + 128, "size": 128}
    assert result["checks"] == {
        "starts_at_ram": scenario != "ram_mismatch",
        "fits_in_ram": scenario != "ram_mismatch",
        "matches_configured_size": scenario != "size_mismatch",
    }
    assert (
        result["layout_artifact"]["sha256"] == hashlib.sha256(layout_path.read_bytes()).hexdigest()
    )
    assert (
        result["config_artifact"]["sha256"] == hashlib.sha256(config_path.read_bytes()).hexdigest()
    )
    with pytest.raises(ValueError, match="exactly one RAM region"):
        project_camelot_exchange(saved, link_id, "sample_c_app")

    async def prompt() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1")
        app._projects = projects
        await app._manage_project(["--load", "device"])
        response = await app._manage_project(["--firmware-exchange", str(link_id), "sample-c-app"])
        assert json.loads(response)["checks"] == result["checks"]

    asyncio.run(prompt())
    original_layout = layout_path.read_bytes()
    layout_path.write_text("{}")
    with pytest.raises(ValueError, match="changed since transfer"):
        project_camelot_exchange(saved, link_id, "sample-c-app")
    layout_path.write_bytes(original_layout)
    config_path.write_text("{}")
    with pytest.raises(ValueError, match="changed since transfer"):
        project_camelot_exchange(saved, link_id, "sample-c-app")


def test_declared_project_elf_import_is_explicit_and_unlinked(tmp_path: Path) -> None:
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
        app.client.request = Mock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
        saved = app._saved_project
        assert saved is not None
        await app.execute_command(f"project --firmware-import application hello {elf}")
        result = json.loads(app._append_output.call_args.args[0])
        assert result["image_id"]
        assert result["artifact_sha256"] == hashlib.sha256((root / elf).read_bytes()).hexdigest()
        assert result["analysis"] is None and result["link_id"] is None
        image = FirmwareWorkspace(saved.firmware).get_image(result["image_id"])
        assert image is not None
        assert firmware_input_digest(image) == result["artifact_sha256"]
        inventory = json.loads(await app._manage_project(["--firmware"]))
        assert inventory["links"] == []
        assert any(item["image_id"] == image.image_id for item in inventory["images"])
        app.client.request.assert_not_called()  # type: ignore[attr-defined]

        with pytest.raises(ValueError, match="declared executable"):
            await app._manage_project(["--firmware-import", "application", "unknown", elf])
        (root / elf).write_bytes(b"changed")
        with pytest.raises(ValueError, match="not current: changed"):
            await app._manage_project(["--firmware-import", "application", "hello", elf])

        reopened = SilicoreDashboardApp("ws://127.0.0.1:1")
        reopened._append_output = Mock()
        reopened._projects = projects
        reopened.client.request = Mock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
        await reopened._manage_project(["--load", "device"])
        await reopened.execute_command(f"project --firmware-import application hello {elf}")
        reopened.client.request.assert_not_called()  # type: ignore[attr-defined]

    asyncio.run(workflow())


def test_project_panel_imports_selected_elf_without_linking(tmp_path: Path) -> None:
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
        async with app.run_test(size=(160, 70)) as pilot:
            await pilot.pause()
            await app._manage_project(["--create", "device", "1"])
            app.query_one("#central-tabs", TabbedContent).active = "project-tab"
            app.query_one("#project-firmware-section", Collapsible).collapsed = False
            await pilot.pause()
            app.query_one("#project-firmware-refresh", Button).press()
            await pilot.pause(0.2)
            selector = app.query_one("#project-firmware-elf", Select)
            selector.value = json.dumps(["application", "hello", elf])
            app.query_one("#project-firmware-import", Button).press()
            await pilot.pause(0.3)
            image_id = app.query_one("#project-firmware-image", Select).value
            assert isinstance(image_id, str)
            assert image_id != Select.NULL
            data = "\n".join(
                line.text for line in app.query_one("#project-firmware-view", RichLog).lines
            )
            assert image_id in data
            assert "links:" in data and "(empty list)" in data

    asyncio.run(workflow())


@pytest.mark.parametrize("damage", ["artifact_changed", "artifact_missing", "manifest_invalid"])
def test_independent_project_images_remain_accessible_when_another_is_corrupt(
    tmp_path: Path, damage: str
) -> None:
    root = tmp_path / "source"
    _make_project(root)
    hello = "output/build/camelot_private/hello.elf"
    other = "output/build/camelot_private/sample-c-app.elf"
    (root / hello).write_bytes(_minimal_elf())
    (root / other).write_bytes(_minimal_elf() + b"other")
    loaded = asyncio.run(load_project(FakeProjectRpc(), root, "camelot"))
    projects = Projects(tmp_path / "projects")

    async def workflow() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1")
        app._projects = projects
        app._audit.set_project(loaded)
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await app._manage_project(["--create", "device", "1"])
            workspace = FirmwareWorkspace(projects.root / "device" / "firmware")
            broken = workspace.import_image(root / hello)
            valid = workspace.import_image(root / other)
            save_analysis_result(
                broken, "ghidra", _analysis_result(broken, firmware_input_digest(broken))
            )
            analysis = _analysis_result(valid, firmware_input_digest(valid))
            save_analysis_result(valid, "ghidra", analysis)
            first = json.loads(
                await app._manage_project(
                    ["--firmware-link", "application", "hello", hello, broken.image_id, "ghidra"]
                )
            )
            second = json.loads(
                await app._manage_project(
                    [
                        "--firmware-link",
                        "application",
                        "sample_c_app",
                        other,
                        valid.image_id,
                        "ghidra",
                    ]
                )
            )
            await app._manage_project(["--load", "device"])
            app.client.request = Mock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
            artifact = broken.directory / "artifacts" / "firmware.elf"
            if damage == "artifact_changed":
                artifact.write_bytes(b"corrupt")
            elif damage == "artifact_missing":
                artifact.unlink()
            else:
                broken.manifest_path.write_text("{invalid")
            inventory = json.loads(await app._manage_project(["--firmware"]))
            by_id = {item["id"]: item for item in inventory["links"]}
            assert by_id[first["id"]]["status"] == "unavailable_image"
            assert by_id[first["id"]]["image_reason"]
            assert by_id[first["id"]]["analysis_status"] == "unavailable"
            assert by_id[first["id"]]["analysis_reason"] == by_id[first["id"]]["image_reason"]
            assert by_id[second["id"]]["status"] == "current"
            invalid = next(
                item for item in inventory["images"] if item["image_id"] == broken.image_id
            )
            assert invalid["status"] == "unavailable" and invalid["reason"]
            saved = app._saved_project
            assert saved is not None
            assert project_firmware_functions(saved, second["id"])["image_id"] == valid.image_id
            await app._execute_product_command(
                "attach", ["attach", "project-firmware", str(second["id"])]
            )
            await app._manage_project(["--firmware-review", str(second["id"])])
            snapshot = app.query_one(ReversePanel)._snapshot
            assert snapshot is not None and snapshot.image.image_id == valid.image_id
            app.query_one("#central-tabs", TabbedContent).active = "reverse-tab-image"
            await pilot.pause()
            assert "1 unavailable" in str(app.query_one("#reverse-status", Static).render())
            page = project_details(None, "firmware_links", 0, 10, saved_project=saved)
            assert {item["status"] for item in page["items"]} == {"unavailable_image", "current"}
            with pytest.raises(ValueError, match="unavailable_image"):
                await app._manage_project(["--firmware-review", str(first["id"])])
            app.client.request.assert_not_called()  # type: ignore[attr-defined]

    asyncio.run(workflow())


def test_multi_elf_project_correlation_survives_offline_reload(tmp_path: Path) -> None:
    """Keep distinct ELF/DWARF provenance through an offline multi-component workflow."""
    if shutil.which("gcc") is None:
        pytest.skip("gcc is required")
    root = tmp_path / "source"
    _make_project(root)
    paths = (
        ("hello", "output/build/camelot_private/hello.elf", "hello_entry", "hello.c"),
        (
            "sample_c_app",
            "output/build/camelot_private/sample-c-app.elf",
            "sample_entry",
            "sample.c",
        ),
    )
    functions: dict[str, tuple[int, int, str]] = {}
    for index, (_, path, function, filename) in enumerate(paths):
        source = root / filename
        source.write_text(
            f"int {function}(int n) {{ return n + {index + 1}; }}\n"
            f"int main(void) {{ return {function}(1); }}\n"
        )
        subprocess.run(
            ["gcc", "-g", "-O0", "-no-pie", str(source), "-o", str(root / path)], check=True
        )
        with (root / path).open("rb") as stream:
            elf = ELFFile(stream)
            symbol = elf.get_section_by_name(".symtab").get_symbol_by_name(function)[0]
            start, size = symbol["st_value"], symbol["st_size"]
            section = elf.get_section(symbol["st_shndx"])
            stream.seek(section["sh_offset"] + start - section["sh_addr"])
            functions[function] = (start, size, stream.read(1).hex())
    loaded = asyncio.run(load_project(FakeProjectRpc(chunk_size=65536), root, "camelot"))
    projects = Projects(tmp_path / "projects")

    async def workflow() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1")
        app._append_output = Mock()
        app._projects = projects
        app._audit.set_project(loaded)
        await app._manage_project(["--create", "device", "1"])
        workspace = FirmwareWorkspace(projects.root / "device" / "firmware")
        images = [workspace.import_image(root / path) for _, path, _, _ in paths]
        duplicate = workspace.import_image(root / paths[0][1])
        for image, (_, _, name, _) in zip(images, paths, strict=True):
            start, size, encoded = functions[name]
            analysis = _analysis_result(image, firmware_input_digest(image))
            analysis["functions"] = [
                {
                    "start": start,
                    "end": start + size,
                    "name": name,
                    "instructions": [
                        {"address": start, "bytes": encoded, "mnemonic": "fixture", "operands": []}
                    ],
                    "memory_references": [],
                    "calls": [],
                    "basic_blocks": [],
                }
            ]
            save_analysis_result(image, "ghidra", analysis)
        inventory = json.loads(await app._manage_project(["--firmware"]))
        hello = next(item for item in inventory["executables"] if item["path"] == paths[0][1])
        assert set(hello["matching_images"]) == {images[0].image_id, duplicate.image_id}
        assert images[1].image_id not in hello["matching_images"]
        links = [
            json.loads(
                await app._manage_project(
                    ["--firmware-link", "application", name, path, image.image_id, "ghidra"]
                )
            )
            for image, (name, path, _, _) in zip(images, paths, strict=True)
        ]
        assert links[0]["artifact_sha256"] != links[1]["artifact_sha256"]
        for link, (_, _, name, source) in zip(links, paths, strict=True):
            start = functions[name][0]
            await app._execute_product_command(
                "attach",
                [
                    "attach",
                    "project-correlate",
                    str(link["id"]),
                    hex(start),
                    hex(start),
                    "--source",
                    source,
                ],
            )
        saved = app._saved_project
        assert saved is not None
        before = json.loads(json.dumps(store.load(saved.database).report()["history"]))
        for record, link, (_, path, name, source) in zip(before, links, paths, strict=True):
            action = record["action"]
            assert action["project_link_id"] == link["id"]
            assert action["location"]["function_name"] == name
            assert any(item["reference"] == f"project ELF: {path}" for item in action["artifacts"])
            assert any(item["reference"] == source for item in action["artifacts"])

        reopened = SilicoreDashboardApp("ws://127.0.0.1:1")
        reopened._projects = projects
        async with reopened.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            await reopened._manage_project(["--load", "device"])
            reopened.client.request = Mock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
            assert reopened._audit.project is None
            for link, (_, _, name, source) in zip(links, paths, strict=True):
                start = functions[name][0]
                page = json.loads(
                    await reopened._manage_project(["--firmware-functions", str(link["id"])])
                )
                assert page["image_id"] == link["image_id"]
                assert page["items"][0]["name"] == name
                await reopened._manage_project(["--firmware-review", str(link["id"]), hex(start)])
                panel = reopened.query_one(ReversePanel)
                assert panel._snapshot is not None
                assert panel._snapshot.image.image_id == link["image_id"]
                with pytest.raises(ValueError, match="matching active transferred project"):
                    await reopened._execute_product_command(
                        "attach",
                        [
                            "attach",
                            "project-correlate",
                            str(link["id"]),
                            hex(start),
                            hex(start),
                            "--source",
                            source,
                        ],
                    )
            damaged = images[0].directory / "artifacts" / "firmware.elf"
            original = damaged.read_bytes()
            damaged.write_bytes(b"damaged")
            start = functions[paths[1][2]][0]
            await reopened._execute_product_command(
                "attach",
                ["attach", "project-correlate", str(links[1]["id"]), hex(start), hex(start)],
            )
            inventory = json.loads(await reopened._manage_project(["--firmware"]))
            by_id = {item["id"]: item for item in inventory["links"]}
            assert by_id[links[0]["id"]]["status"] == "unavailable_image"
            assert by_id[links[1]["id"]]["status"] == "current"
            damaged.write_bytes(original)
            (root / paths[0][1]).write_bytes(b"modified")
            inventory = json.loads(await reopened._manage_project(["--firmware"]))
            by_id = {item["id"]: item for item in inventory["links"]}
            assert by_id[links[0]["id"]]["status"] == "stale_artifact"
            assert by_id[links[1]["id"]]["status"] == "current"
            page = project_details(
                None, "firmware_links", 0, 10, saved_project=reopened._saved_project
            )
            assert len(page["items"]) == 2
            report = tmp_path / "multi-elf-report.json"
            await reopened._execute_product_command("report", ["report", str(report)])
            history = json.loads(report.read_text())["history"]
            assert history[:2] == before
            assert history[2]["action"]["project_link_id"] == links[1]["id"]
            reopened.client.request.assert_not_called()  # type: ignore[attr-defined]

    asyncio.run(workflow())


def test_linked_instruction_correlation_and_function_navigation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if shutil.which("gcc") is None:
        pytest.skip("gcc is required")
    root = tmp_path / "source"
    _make_project(root)
    source = root / "hello.c"
    source.write_text("int answer(int n) { return n + 3; }\nint main(void) { return answer(1); }\n")
    elf = "output/build/camelot_private/hello.elf"
    subprocess.run(["gcc", "-g", "-O0", "-no-pie", str(source), "-o", str(root / elf)], check=True)
    with (root / elf).open("rb") as stream:
        symbol = ELFFile(stream).get_section_by_name(".symtab").get_symbol_by_name("answer")[0]
        start, size = symbol["st_value"], symbol["st_size"]
    address = start + 1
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
        analysis["functions"] = [
            {
                "start": start,
                "end": start + size,
                "name": "answer",
                "instructions": [
                    {"address": address, "bytes": "90", "mnemonic": "nop", "operands": []}
                ],
                "memory_references": [],
                "calls": [],
                "basic_blocks": [],
            }
        ]
        analysis_path = save_analysis_result(image, "ghidra", analysis)
        args = ["application", "hello", elf, image.image_id]
        link = json.loads(await app._manage_project(["--firmware-link", *args, "ghidra"]))
        without_analysis = json.loads(await app._manage_project(["--firmware-link", *args]))
        duplicate_link = json.loads(await app._manage_project(["--firmware-link", *args, "ghidra"]))
        saved = app._saved_project
        assert saved is not None
        page = json.loads(await app._manage_project(["--firmware-functions", str(link["id"])]))
        assert page["items"][0]["start"] == start
        assert page["analysis_sha256"] == link["analysis_sha256"]
        assert project_firmware_functions(saved, link["id"], 1)["items"] == []
        with pytest.raises(ValueError, match="no selected analysis"):
            project_firmware_functions(saved, without_analysis["id"])
        with pytest.raises(ValueError, match="invalid function page"):
            project_firmware_functions(saved, link["id"], -1)

        params = ["attach", "project-correlate", str(link["id"]), hex(start), hex(address)]
        with pytest.raises(ValueError, match="instruction"):
            await app._execute_product_command(
                "correlate", ["attach", "project-correlate", str(link["id"]), hex(start), "0"]
            )
        with pytest.raises(ValueError, match="no selected analysis"):
            await app._execute_product_command(
                "correlate",
                [
                    "attach",
                    "project-correlate",
                    str(without_analysis["id"]),
                    hex(start),
                    hex(address),
                ],
            )
        import silicore_dashboard.product_audit as product_audit

        correlate = product_audit._correlate

        def change_during_correlation(
            args: list[str], workspace: FirmwareWorkspace, project: ProjectContext | None
        ) -> ElfAnalysisEvidence:
            result = correlate(args, workspace, project)
            analysis["program"]["name"] = "changed during correlation"  # type: ignore[index]
            save_analysis_result(image, "ghidra", analysis)
            return result

        with monkeypatch.context() as patch:
            patch.setattr(product_audit, "_correlate", change_during_correlation)
            with pytest.raises(ValueError, match="analysis is not current: changed"):
                await app._execute_product_command("correlate", params)
        assert not store.load(saved.database).records
        analysis["program"]["name"] = "firmware"  # type: ignore[index]
        save_analysis_result(image, "ghidra", analysis)
        with ContextStore(saved.database) as journal:
            responses = _responses()
            responses["svd.peripherals"] = {
                "loaded": True,
                "device": "Device",
                "peripherals": [],
            }
            snapshot = (await app._audit.refresh(FakeRpc(responses), detailed_svd=True)).to_json()
            journal.start_audit("Review", snapshot)
            app._audit_journal = journal
            await app._manage_project(["--firmware-functions", str(link["id"])])
            await app._execute_product_command("correlate", [*params, "--source", "hello.c"])
            metadata, events = journal.read_audit()
            assert any(
                event["kind"] == "manual_result"
                and "project_firmware_functions" in event["payload"]["data"]
                for event in events
            )
            write_report(tmp_path / "dossier.json", make_report(metadata, events, None))
            journal.stop_audit({})
            app._audit_journal = None
        reopened = SilicoreDashboardApp("ws://127.0.0.1:1")
        reopened._append_output = Mock()
        reopened._projects = projects
        reopened.client.request = Mock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
        await reopened._manage_project(["--load", "device"])
        with pytest.raises(ValueError, match="matching active transferred project"):
            await reopened._execute_product_command("correlate", [*params, "--source", "hello.c"])
        await reopened._execute_product_command("correlate", params)
        duplicate_params = [
            "attach",
            "project-correlate",
            str(duplicate_link["id"]),
            hex(start),
            hex(address),
        ]
        await reopened._execute_product_command("correlate", duplicate_params)
        records = store.load(saved.database).records
        first, second = records[0].action, records[1].action
        assert first.project_link_id == second.project_link_id == link["id"]  # type: ignore[union-attr]
        assert first.elf.locations[0].file == "hello.c"  # type: ignore[union-attr]
        assert first.location.instruction_address == address  # type: ignore[union-attr]
        assert any(
            item.reference == "hello.c"
            and item.sha256 == hashlib.sha256(source.read_bytes()).hexdigest()
            for item in first.artifacts  # type: ignore[union-attr]
        )
        shared = _tools(store.load(saved.database))(
            "audit_evidence", {"requirement": "analysis", "offset": 0}
        )
        assert shared["items"][0]["project_firmware"]["link_id"] == link["id"]
        assert shared["items"][0]["elf"]["locations"][0]["line"] == 1
        assert shared["items"][1]["project_firmware"]["link_id"] == duplicate_link["id"]
        report = tmp_path / "correlation.json"
        await reopened._execute_product_command("report", ["report", str(report)])
        assert (
            json.loads(report.read_text())["history"][1]["action"]["project_link_id"] == link["id"]
        )
        analysis["program"]["name"] = "replacement"  # type: ignore[index]
        save_analysis_result(image, "ghidra", analysis)
        with pytest.raises(ValueError, match="analysis is not current: changed"):
            await reopened._manage_project(["--firmware-functions", str(link["id"])])
        with pytest.raises(ValueError, match="analysis is not current: changed"):
            await reopened._execute_product_command("correlate", params)
        assert hashlib.sha256(analysis_path.read_bytes()).hexdigest() != link["analysis_sha256"]
        reopened.client.request.assert_not_called()  # type: ignore[attr-defined]

    asyncio.run(workflow())


def test_linked_functions_and_instruction_from_project_form(tmp_path: Path) -> None:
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
        async with app.run_test(size=(160, 85)) as pilot:
            await pilot.pause()
            await app._manage_project(["--create", "device", "1"])
            image = FirmwareWorkspace(projects.root / "device" / "firmware").import_image(
                root / elf
            )
            analysis = _analysis_result(image, firmware_input_digest(image))
            analysis["functions"] = [
                {
                    "start": 0x8001000,
                    "end": 0x8001004,
                    "name": "entry",
                    "instructions": [
                        {"address": 0x8001000, "bytes": "00", "mnemonic": "nop", "operands": []}
                    ],
                    "memory_references": [],
                    "calls": [],
                    "basic_blocks": [],
                }
            ]
            save_analysis_result(image, "ghidra", analysis)
            await app._manage_project(
                ["--firmware-link", "application", "hello", elf, image.image_id, "ghidra"]
            )
            app.query_one("#central-tabs", TabbedContent).active = "project-tab"
            app.query_one("#project-firmware-section", Collapsible).collapsed = False
            await pilot.pause()

            async def click(selector: str) -> None:
                button = app.query_one(selector, Button)
                button.press()
                await pilot.pause(0.3)

            await click("#project-firmware-refresh")
            app.query_one("#project-firmware-saved", Select).value = "1"
            app.query_one("#project-firmware-navigation", Collapsible).collapsed = False
            await pilot.pause()
            await click("#project-firmware-functions")
            text = "\n".join(
                line.text for line in app.query_one("#project-firmware-view", RichLog).lines
            )
            assert "entry" in text
            app.query_one("#project-firmware-function", Input).value = "0x8001000"
            app.query_one("#project-firmware-instruction", Input).value = "0x8001000"
            await click("#project-firmware-correlate")
            project = store.load(projects.root / "device" / "project.sqlite")
            assert project.report()["history"][0]["action"]["project_link_id"] == 1
            await click("#project-firmware-review")
            panel = app.query_one(ReversePanel)
            assert app.query_one("#central-tabs", TabbedContent).active == "reverse-tab-symbols"
            assert panel._snapshot is not None
            assert app.query_one("#reverse-function", Select).value == 0x8001000

    asyncio.run(workflow())


def test_linked_reverse_review_offline_and_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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
        async with app.run_test(size=(160, 85)) as pilot:
            await pilot.pause()
            await app._manage_project(["--create", "device", "1"])
            image = FirmwareWorkspace(projects.root / "device" / "firmware").import_image(
                root / elf
            )
            analysis = _analysis_result(image, firmware_input_digest(image))
            analysis["functions"] = [
                {
                    "start": address,
                    "end": address + 4,
                    "name": f"function_{address:x}",
                    "instructions": [],
                    "memory_references": [],
                    "calls": [],
                    "basic_blocks": [],
                }
                for address in (0x8001000, 0x8002000)
            ]
            save_analysis_result(image, "ghidra", analysis)
            args = ["application", "hello", elf, image.image_id]
            link = json.loads(await app._manage_project(["--firmware-link", *args, "ghidra"]))
            empty = json.loads(await app._manage_project(["--firmware-link", *args]))
            await app._manage_project(["--load", "device"])
            app.client.request = Mock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
            assert app._audit.project is None
            panel = app.query_one(ReversePanel)
            app.query_one("#reverse-svd", Input).value = str(tmp_path / "nonexistent.svd")
            app.query_one("#reverse-target-svd", Checkbox).value = True
            app.query_one("#reverse-indirect", Checkbox).value = True
            app.query_one("#reverse-function-filter", Input).value = "not a function"
            saved = app._saved_project
            assert saved is not None
            with ContextStore(saved.database) as journal:
                snapshot = await app._audit.refresh(FakeRpc(_responses()), detailed_svd=True)
                journal.start_audit("Review", snapshot.to_json())
                app._audit_journal = journal
                await app._execute_manual_command(
                    f"project --firmware-review {link['id']} 0x8002000"
                )
                assert panel._snapshot is not None
                assert panel._snapshot.image.image_id == image.image_id
                assert panel._snapshot.result_sha256 == link["analysis_sha256"]
                assert panel._snapshot.profile is None
                assert app.query_one("#reverse-function", Select).value == 0x8002000
                assert not app.query_one("#reverse-target-svd", Checkbox).value
                assert not app.query_one("#reverse-indirect", Checkbox).value
                assert not app.query_one("#reverse-svd", Input).value
                assert panel._project_link is not None
                assert panel._project_link[1]["id"] == link["id"]
                context = app.query_one("#reverse-link-context", Static)
                assert "association #1" in str(context.render())
                tabs = app.query_one("#central-tabs", TabbedContent)
                tabs.active = "reverse-tab-image"
                await pilot.pause()
                image_text = "\n".join(
                    line.text for line in app.query_one("#reverse-image-view", RichLog).lines
                )
                assert link["artifact_sha256"] in image_text
                assert link["analysis_sha256"] in image_text
                tabs.active = "reverse-tab-symbols"
                await pilot.resize_terminal(80, 24)
                await pilot.pause()
                tabs.active = "reverse-tab-image"
                await pilot.pause()
                tabs.active = "reverse-tab-symbols"
                await pilot.pause()
                assert context.region.height == 1
                details = app.query_one("#reverse-functions-view", RichLog)
                viewport = app.query_one("#panels").scrollable_content_region
                pane = app.query_one("#reverse-tab-symbols").scrollable_content_region
                assert details.region.intersection(viewport).intersection(pane).height >= 2
                await pilot.resize_terminal(160, 85)
                await pilot.pause()
                metadata, events = journal.read_audit()
                assert any(
                    event["kind"] == "manual_result"
                    and "project_firmware_review" in event["payload"]["data"]
                    for event in events
                )
                write_report(tmp_path / "review.json", make_report(metadata, events, None))
                journal.stop_audit({})
                app._audit_journal = None
            previous = panel._snapshot
            with pytest.raises(ValueError, match="no selected analysis"):
                await app._manage_project(["--firmware-review", str(empty["id"])])
            with pytest.raises(ValueError, match="absent or ambiguous"):
                await app._manage_project(["--firmware-review", str(link["id"]), "0x12"])
            assert panel._snapshot is previous
            (root / elf).write_bytes(b"changed")
            with pytest.raises(ValueError, match="stale_artifact"):
                await app._manage_project(["--firmware-review", str(link["id"])])
            with ContextStore(saved.database) as journal:
                panel._journal = lambda: journal
                with pytest.raises(ValueError, match="stale_artifact"):
                    await panel._save_symbol()
                panel._journal = None
            (root / elf).write_bytes(_minimal_elf())
            analysis["program"]["name"] = "replacement"  # type: ignore[index]
            save_analysis_result(image, "ghidra", analysis)
            with pytest.raises(ValueError, match="analysis is not current: changed"):
                await app._manage_project(["--firmware-review", str(link["id"])])
            analysis["program"]["name"] = "firmware"  # type: ignore[index]
            save_analysis_result(image, "ghidra", analysis)

            import silicore_dashboard.reverse_screen as reverse_screen

            load = reverse_screen.load_reverse_snapshot

            def replace_during_load(*args: object) -> object:
                snapshot = load(*args)  # type: ignore[arg-type]
                analysis["program"]["name"] = "changed during opening"  # type: ignore[index]
                save_analysis_result(image, "ghidra", analysis)
                return snapshot

            with monkeypatch.context() as patch:
                patch.setattr(reverse_screen, "load_reverse_snapshot", replace_during_load)
                with pytest.raises(ValueError, match="analysis is not current: changed"):
                    await app._manage_project(["--firmware-review", str(link["id"])])
            assert panel._snapshot is previous
            analysis["program"]["name"] = "firmware"  # type: ignore[index]
            save_analysis_result(image, "ghidra", analysis)

            entered, release = Event(), Event()
            check_link = reverse_screen.current_project_firmware_link

            def blocked_link(*args: object, **kwargs: object) -> object:
                entered.set()
                if not release.wait(10):
                    raise TimeoutError("test did not release association check")
                return check_link(*args, **kwargs)  # type: ignore[arg-type]

            with monkeypatch.context() as patch:
                patch.setattr(reverse_screen, "current_project_firmware_link", blocked_link)
                task = asyncio.create_task(
                    app._manage_project(["--firmware-review", str(link["id"])])
                )
                try:
                    assert await asyncio.to_thread(entered.wait, 10)
                    with pytest.raises(StoreError, match="current operation"):
                        await app._manage_project(["--load", "device"])
                    app._saved_project = replace(saved)
                finally:
                    release.set()
                with pytest.raises(ValueError, match="project or firmware association changed"):
                    await task
                app._saved_project = saved
            assert panel._snapshot is previous

            entered, release = Event(), Event()
            inspect_images = panel._workspace.inspect_images
            first = True

            def slow_refresh() -> tuple[tuple[FirmwareImage, ...], dict[str, str]]:
                nonlocal first
                if first:
                    first = False
                    entered.set()
                    if not release.wait(10):
                        raise TimeoutError("test did not release image refresh")
                    return (), {}
                return inspect_images()

            with monkeypatch.context() as patch:
                patch.setattr(panel._workspace, "inspect_images", slow_refresh)
                refresh = asyncio.create_task(panel.refresh_images())
                try:
                    assert await asyncio.to_thread(entered.wait, 10)
                    await app._manage_project(["--firmware-review", str(link["id"])])
                finally:
                    release.set()
                await refresh
            assert panel._snapshot is not None
            assert app.query_one("#reverse-image", Select).value == image.image_id
            await panel._load()
            assert panel._snapshot is not None and panel._project_link is None
            image.directory.rename(tmp_path / "removed-image")
            with pytest.raises(ValueError, match="missing_image"):
                await app._manage_project(["--firmware-review", str(link["id"])])
            app.client.request.assert_not_called()  # type: ignore[attr-defined]

    asyncio.run(workflow())


def test_linked_function_pages_are_bounded(tmp_path: Path) -> None:
    root = tmp_path / "source"
    _make_project(root)
    elf = "output/build/camelot_private/hello.elf"
    (root / elf).write_bytes(_minimal_elf())
    loaded = asyncio.run(load_project(FakeProjectRpc(), root, "camelot"))
    app = SilicoreDashboardApp("ws://127.0.0.1:1")
    app._append_output = Mock()
    app._projects = Projects(tmp_path / "projects")
    app._audit.set_project(loaded)

    async def workflow() -> None:
        await app._manage_project(["--create", "device", "1"])
        saved = app._saved_project
        assert saved is not None
        image = FirmwareWorkspace(saved.firmware).import_image(root / elf)
        analysis = _analysis_result(image, firmware_input_digest(image))
        analysis["functions"] = [
            {
                "start": 0x8001000 + index * 4,
                "end": 0x8001004 + index * 4,
                "name": f"function{index}" + "x" * 1400,
                "instructions": [],
                "memory_references": [],
                "calls": [],
                "basic_blocks": [],
            }
            for index in range(10)
        ]
        save_analysis_result(image, "ghidra", analysis)
        await app._manage_project(
            ["--firmware-link", "application", "hello", elf, image.image_id, "ghidra"]
        )
        page = project_firmware_functions(saved, 1)
        assert page["byte_limited"] is True and page["has_more"] is True
        assert len(json.dumps({"result": page, "truncated": False}, ensure_ascii=True)) <= 8192
        assert 0 < len(page["items"]) < 10
        following = project_firmware_functions(saved, 1, len(page["items"]))
        assert following["items"][0]["name"].startswith(f"function{len(page['items'])}")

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
    from silicore_analysis.elf import ElfAddressEvidence, ElfLocation
    from silicore_audit.model import (
        AnalysisLocation,
        AuditArtifact,
        AuditProject,
        ProjectElfAnalysisEvidence,
        ProjectFirmwareEvidence,
    )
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
    instruction = ProjectElfAnalysisEvidence(
        "analysis",
        "project device, link 7: answer",
        evidence.artifacts,
        "Static correlation only.",
        AnalysisLocation(0x1000, "answer", 0x1000, "nop", (), (), ()),
        ElfAddressEvidence(("answer",), (ElfLocation("hello.c", 1, None, 0),), ()),
        "device",
        7,
    )
    path = tmp_path / "report.pdf"
    export(path, AuditProject("device", "1").append(evidence).append(instruction))
    text = "\n".join(page.extract_text() for page in pypdf.PdfReader(path).pages)
    assert "hello.elf" in text
    assert "image-1" in text
    assert "ghidra result" in text
    assert "project_link_id" in text
    assert "hello.c" in text
    assert "answer" in text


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
