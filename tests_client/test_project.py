# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""The client stages local RTOS projects to pyGdbServer and loads them into GDB."""

import asyncio
import base64
import hashlib
import json
from pathlib import Path
import shlex
from dataclasses import replace
from typing import Any
from unittest.mock import Mock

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
from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.project import ProjectLoadError, load_project, supported_project_types
from silicore_dashboard.project_screen import ProjectPanel
from silicore_dashboard.projects import Projects, current_threat_model
from silicore_dashboard.llm.store import ContextStore, StoreError
from silicore_dashboard.rpc import RpcError
from pyGdbToolkit.shared.rtos import DEFAULT_PROJECT_REGISTRY, project_manifest
from pyGdbToolkit.shared.rtos import zephyr
from agent_harness import until

PROJECT = (
    b"[kernel]\n[runtime]\n"
    b"[application.hello]\nprovides = ['hello.elf']\n"
    b"[application.sample_c_app]\nprovides = ['sample-c-app.elf']\n"
)
KCONFIG = "output/build/kernel/subprojects/kconfig-1.2/generated_kconfig.json"
ZEPHYR_BUILD = b"""version: '0.1.0'
cmake:
  application: {source-dir: /client/workspace/zephyr/samples/basic/blinky}
  board: {name: nucleo_u5a5zj_q, qualifiers: stm32u5a5xx}
  zephyr: {version: '4.5.99', zephyr-base: /client/workspace/zephyr}
"""


def _snapshot(path: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "selected_rtos": "camelot",
        "loaded": True,
        "project_path": path,
        "task_list": {
            "address": 0x2000_0000,
            "size": 0x400,
            "entry_size": 0x200,
            "slots": [
                {
                    "index": 0,
                    "address": 0x2000_0000,
                    "task_name": "blinky",
                    "text_address": 0x0800_4000,
                    "ram_address": 0x2000_4000,
                    "metadata": {},
                },
                {
                    "index": 1,
                    "address": 0x2000_0200,
                    "task_name": None,
                    "text_address": 0,
                    "ram_address": 0,
                    "metadata": {},
                },
            ],
        },
        "scheduler_trace": None,
    }


class FakeProjectRpc:
    """Answer the ``rtos.project.*`` methods with a real shared provider manifest."""

    def __init__(
        self,
        *,
        chunk_size: int = 7,
        fail: dict[str, Exception] | None = None,
        rtos: str = "camelot",
    ) -> None:
        self.requests: list[tuple[str, dict[str, Any]]] = []
        self.files: dict[str, bytearray] = {}
        self.rtos = rtos
        self.manifest = project_manifest(rtos)
        self.aborted = False
        self.chunk_size = chunk_size
        self.fail = dict(fail or {})
        self.server_path = "/srv/stage/project"
        self.commit_result: dict[str, Any] | Any = None

    @property
    def methods(self) -> list[str]:
        """Received method names, in arrival order."""
        return [method for method, _ in self.requests]

    async def request(
        self, method: str, params: dict[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        """Dispatch one scripted JSON-RPC request."""
        params = dict(params or {})
        self.requests.append((method, params))
        if method in self.fail:
            raise self.fail[method]
        if method == "rtos.project.begin":
            return {
                "name": params["name"],
                "rtos": params["rtos"],
                "manifest": self.manifest.to_dict(),
                "limits": {"chunk_size": self.chunk_size},
            }
        if method == "rtos.project.put":
            path = params["path"]
            data = base64.b64decode(params["content"], validate=True)
            assert len(data) <= self.chunk_size
            buffer = self.files.setdefault(path, bytearray())
            assert params["offset"] == len(buffer)
            buffer.extend(data)
            complete = len(buffer) == params["size"]
            if complete and path == self.manifest.project_file:
                self.manifest = project_manifest(self.rtos, bytes(buffer))
            return {
                "path": path,
                "next_offset": len(buffer),
                "complete": complete,
                "manifest": self.manifest.to_dict(),
            }
        if method == "rtos.project.commit":
            if self.commit_result is not None:
                return self.commit_result
            snapshot = _snapshot(self.server_path)
            snapshot["selected_rtos"] = self.rtos
            if self.rtos == "zephyr":
                snapshot["task_list"] = None
            return snapshot
        if method == "rtos.project.abort":
            self.aborted = True
            return {"name": params["name"], "aborted": True}
        raise AssertionError(f"unexpected method: {method}")


def _make_project(
    root: Path,
    *,
    project: bytes = PROJECT,
    skip: tuple[str, ...] = (),
    kconfigs: tuple[str, ...] = (KCONFIG,),
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "project.toml").write_bytes(project)
    manifest = project_manifest("camelot", project)
    for path in manifest.required:
        if path in skip or path == "project.toml":
            continue
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(b"artifact:" + path.encode())
    for kconfig in kconfigs:
        (root / kconfig).parent.mkdir(parents=True, exist_ok=True)
        (root / kconfig).write_bytes(b"{}")


def test_named_project_reopens_offline_and_isolates_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Named project creation, prompt commands and the selector share persistent state."""
    monkeypatch.setenv("HOME", str(tmp_path))
    root = tmp_path / "source"
    _make_project(root)

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1")
        async with app.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            app._connected = True
            rpc = FakeProjectRpc()
            app.client.request = rpc.request  # type: ignore[method-assign]
            await app.execute_command(shlex.join(["project", str(root), "camelot"]))
            app.query_one("#central-tabs", TabbedContent).active = "project-tab"
            await pilot.pause()
            await app.execute_command("project --create alpha 1")
            database = tmp_path / ".silicore-toolkit/projects/alpha/project.sqlite"
            assert database.is_file()
            assert app._product.path == database
            assert app._firmware_workspace.root == database.parent / "firmware"
            with ContextStore(database) as journal:
                assert journal.list_sessions() == ()
            await app.execute_command(
                shlex.join(
                    ["audit", "product", "threat", "create", "apps", "Apps", "camelot", str(root)]
                )
            )
            assert store.load_threat_models(database)[0].model_id == "apps"
            started, release = asyncio.Event(), asyncio.Event()
            rpc = FakeProjectRpc()

            async def delayed_request(
                method: str, params: dict[str, Any] | None = None, timeout: float = 60.0
            ) -> Any:
                if method == "rtos.project.begin":
                    started.set()
                    await release.wait()
                return await rpc.request(method, params, timeout)

            app.client.request = delayed_request  # type: ignore[method-assign]
            transfer = asyncio.create_task(
                app.execute_command(shlex.join(["project", str(root), "camelot"]))
            )
            await started.wait()
            with pytest.raises(StoreError, match="wait for the current operation"):
                await app._project_management_form(["--load", "alpha"])
            release.set()
            await transfer
            assert app._saved_project is not None
            assert app._saved_project.name == "alpha"
            await app.execute_command("project --create beta 2")
            beta = tmp_path / ".silicore-toolkit/projects/beta/project.sqlite"
            assert app._product.path == beta
            assert store.load_threat_models(beta) == ()
            old_llm = tmp_path / "legacy llm.sqlite"
            with ContextStore(old_llm) as journal:
                audit_id = journal.start_audit("legacy dossier", {})
                journal.stop_audit({})
            llm_bytes = old_llm.read_bytes()
            await app.execute_command(shlex.join(["project", "--import-llm", str(old_llm)]))
            assert store.load(beta).name == "beta"
            with ContextStore(beta) as journal:
                assert journal.read_audit(audit_id)[0]["title"] == "legacy dossier"
            assert old_llm.read_bytes() == llm_bytes

        reopened = SilicoreDashboardApp("ws://127.0.0.1:1")
        async with reopened.run_test(size=(160, 55)) as pilot:
            await pilot.pause()
            reopened._connected = False
            reopened.client.request = Mock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
            await reopened.execute_command("project --list")
            await reopened.execute_command("project --load alpha")
            details = json.loads(await reopened._manage_project(["--show"]))
            assert details["saved_rtos_context"]["rtos"] == "camelot"
            assert details["source_access"] == "saved authorization is not restored"
            assert reopened._audit.project is None
            assert reopened._product.path == database
            assert reopened._firmware_workspace.root == database.parent / "firmware"
            assert store.load_threat_models(database)[0].model_id == "apps"
            reopened.query_one("#central-tabs", TabbedContent).active = "project-tab"
            await pilot.pause()
            assert "Historical" in str(reopened.query_one("#project-context", Static).render())
            await reopened.execute_command(
                shlex.join(
                    [
                        "audit",
                        "product",
                        "threat",
                        "create",
                        "offline",
                        "Offline model",
                        "camelot",
                        str(root),
                    ]
                )
            )
            assert {item.model_id for item in store.load_threat_models(database)} == {
                "apps",
                "offline",
            }
            await reopened.execute_command("project --load beta")
            assert reopened._saved_project is not None
            assert reopened._saved_project.name == "beta"
            assert store.load_threat_models(reopened._product.path) == ()
            reopened.client.request.assert_not_called()  # type: ignore[attr-defined]

    asyncio.run(exercise())


def test_project_threat_configuration_reopens_and_restores_history(tmp_path: Path) -> None:
    """Threat assumptions and identifiers survive offline reload and historical restoration."""
    from silicore_dashboard.audit import ProjectContext

    root = tmp_path / "source"
    _make_project(root)
    loaded = asyncio.run(load_project(FakeProjectRpc(), root, "camelot"))
    projects = Projects(tmp_path / "projects")
    saved = projects.create("demo", "1", ProjectContext.from_loaded(loaded, "2026-01-01"))

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://localhost")
        app._projects = projects
        app._append_output = Mock()
        await app._manage_project(["select", "demo"])

        async def threat(*args: str) -> Any:
            return json.loads(await app._manage_project(["threat", *args]))

        assert await app._execute_project_command(
            'project threat create apps "Application assumptions" --select'
        )
        created = json.loads(app._append_output.call_args.args[0])
        application = next(
            item
            for item in created["elements"]
            if item["kind"] == "component" and item["name"] == "hello"
        )["id"]
        elf = next(
            item
            for item in created["elements"]
            if item["kind"] == "elf" and item["name"] == "hello.elf"
        )["id"]
        await threat("set", application, "--trust", "untrusted", "--control", "controlled")
        await threat("set", elf, "--fallible", "yes")
        task_model = await threat("add", "task", "hello-task")
        task = next(item["id"] for item in task_model["elements"] if item["kind"] == "task")
        await threat("bind", task, application)
        input_model = await threat("add", "input", "console", "--kind", "uart")
        input_id = next(item["id"] for item in input_model["elements"] if item["kind"] == "input")
        current = await threat("set", input_id, "--trust", "untrusted", "--control", "controlled")
        assert current["version"] == 7
        assert next(item for item in current["elements"] if item["id"] == task)["parent"] == (
            application
        )
        assert next(item for item in current["elements"] if item["id"] == elf)["fallibility"] == (
            "yes"
        )
        assert "history" not in current

        reopened = SilicoreDashboardApp("ws://localhost")
        reopened._projects = projects
        reopened.client.request = Mock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
        await reopened._manage_project(["select", "demo"])
        assert json.loads(await reopened._manage_project(["threat", "show"])) == current
        history = json.loads(await reopened._manage_project(["threat", "history"]))
        assert [item["version"] for item in history] == list(range(1, 8))
        difference = json.loads(await reopened._manage_project(["threat", "diff", "1", "7"]))
        assert "components" in difference and "elements" in difference
        original = json.loads(await reopened._manage_project(["threat", "history", "show", "1"]))
        assert original["version"] == 1
        restored = json.loads(await reopened._manage_project(["threat", "history", "restore", "1"]))
        assert restored["version"] == 8
        assert restored["elements"] == original["elements"]
        assert json.loads(await reopened._manage_project(["threat", "show"])) == restored
        added = json.loads(
            await reopened._manage_project(["threat", "add", "input", "console", "--kind", "uart"])
        )
        new_input = next(item["id"] for item in added["elements"] if item["kind"] == "input")
        assert new_input != input_id
        assert len(store.load_threat_models(saved.database)) == 9
        await reopened._manage_project(["threat", "duplicate", "copy", "Copy"])
        duplicate = next(
            item for item in store.load_threat_models(saved.database) if item.model_id == "copy"
        )
        input_element = next(item for item in duplicate.elements if item.kind == "input")
        altered = replace(
            duplicate,
            version=2,
            elements=tuple(
                (
                    replace(item, name="different")
                    if item.identifier == input_element.identifier
                    else item
                )
                for item in duplicate.elements
            ),
        )
        with pytest.raises(ValueError, match="identifier was reused"):
            store.save_threat_model(saved.database, altered, 1)
        reopened.client.request.assert_not_called()  # type: ignore[attr-defined]

    asyncio.run(exercise())


def test_project_threat_validation_legacy_upgrade_and_changed_elf(tmp_path: Path) -> None:
    """Reject invalid changes, preserve legacy assumptions and flag replaced ELF artifacts."""
    from silicore_audit import project_threat_model
    from silicore_dashboard.audit import ProjectContext
    from silicore_dashboard.projects import select_threat_model

    root = tmp_path / "source"
    _make_project(root)
    loaded = asyncio.run(load_project(FakeProjectRpc(), root, "camelot"))
    context = ProjectContext.from_loaded(loaded, "2026-01-01")
    projects = Projects(tmp_path / "projects")
    saved = projects.create("demo", "1", context)
    legacy = project_threat_model("legacy", "Legacy", "camelot", context.description)
    store.save_threat_model(saved.database, legacy, 0)
    select_threat_model(saved, "legacy")

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://localhost")
        app._projects = projects
        app._append_output = Mock()
        await app._manage_project(["select", "demo"])
        before = json.loads(await app._manage_project(["threat", "show"]))
        assert before["legacy_components"]
        migrated = json.loads(await app._manage_project(["threat", "upgrade"]))
        assert migrated["version"] == 2 and not migrated["legacy_components"]
        elf = next(
            item
            for item in migrated["elements"]
            if item["kind"] == "elf" and item["name"] == "hello.elf"
        )
        application = next(
            item
            for item in migrated["elements"]
            if item["kind"] == "component" and item["name"] == "hello"
        )
        for args in (
            ["set", elf["id"], "--fallible", "maybe"],
            ["set", "elf:99999", "--trust", "trusted"],
            ["bind", elf["id"], application["id"]],
            ["history", "restore", "999"],
        ):
            with pytest.raises(ValueError):
                await app._manage_project(["threat", *args])
        assert current_threat_model(projects.load("demo")).version == 2  # type: ignore[union-attr]
        modified_artifacts = tuple(
            replace(item, sha256="1" * 64) if item.path == elf["path"] else item
            for item in context.artifacts
        )
        projects.update(saved, replace(context, artifacts=modified_artifacts))
        with pytest.raises(ValueError, match="project context changed"):
            await app._manage_project(["threat", "show"])
        await app._manage_project(["select", "demo"])
        inventory = json.loads(await app._manage_project(["threat", "inventory"]))
        assert (
            next(item for item in inventory["elements"] if item["id"] == elf["id"])[
                "project_status"
            ]
            == "changed"
        )
        assert any(
            item.get("path") == elf["path"] for item in inventory["unconfigured_project_elements"]
        )
        upgraded = json.loads(await app._manage_project(["threat", "upgrade"]))
        matching = [item for item in upgraded["elements"] if item.get("path") == elf["path"]]
        assert len(matching) == 2
        assert {item["project_status"] for item in matching} == {"changed", "declared"}
        assert len({item["id"] for item in matching}) == 2
        assert all(item["fallibility"] == "unknown" for item in matching)

    asyncio.run(exercise())


def test_project_threat_is_generic_and_rejects_stale_changes(tmp_path: Path) -> None:
    """Manual components, distinct assumptions and revision guards do not depend on an RTOS."""
    from silicore_dashboard.audit import ProjectContext

    root = tmp_path / "source"
    _make_project(root)
    loaded = asyncio.run(load_project(FakeProjectRpc(), root, "camelot"))
    context = replace(ProjectContext.from_loaded(loaded, "2026-01-01"), rtos="other-os")
    projects = Projects(tmp_path / "projects")
    saved = projects.create("demo", "1", context)

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://localhost")
        app._projects = projects
        app._append_output = Mock()
        await app._manage_project(["select", "demo"])
        await app._manage_project(["threat", "create", "base", "Base", "--select"])
        manual = json.loads(
            await app._manage_project(
                ["threat", "add", "component", "sensor", "--kind", "driver", "--expect", "1"]
            )
        )
        driver = next(item for item in manual["elements"] if item["name"] == "sensor")
        assert driver["project_status"] == "auditor_declared"
        with pytest.raises(ValueError, match="changed"):
            await app._manage_project(
                ["threat", "set", driver["id"], "--trust", "trusted", "--expect", "1"]
            )
        assert current_threat_model(saved).version == 2  # type: ignore[union-attr]
        changed = json.loads(
            await app._manage_project(
                [
                    "threat",
                    "set",
                    driver["id"],
                    "--trust",
                    "trusted",
                    "--control",
                    "controlled",
                    "--fallible",
                    "yes",
                    "--expect",
                    "2",
                ]
            )
        )
        classified = next(item for item in changed["elements"] if item["id"] == driver["id"])
        assert (classified["trust"], classified["controllability"], classified["fallibility"]) == (
            "trusted",
            "controlled",
            "yes",
        )
        task_model = json.loads(await app._manage_project(["threat", "add", "task", "worker"]))
        task = next(item for item in task_model["elements"] if item["name"] == "worker")
        bound = json.loads(await app._manage_project(["threat", "bind", task["id"], driver["id"]]))
        assert next(item for item in bound["elements"] if item["id"] == task["id"])["parent"] == (
            driver["id"]
        )
        with pytest.raises(ValueError, match="unbind"):
            await app._manage_project(["threat", "remove", driver["id"]])
        await app._execute_audit_command("audit product threat bind-task base 5 worker hello")
        rebound = json.loads(await app._manage_project(["threat", "show"]))
        parent = next(item for item in rebound["elements"] if item["name"] == "hello")
        assert next(item for item in rebound["elements"] if item["id"] == task["id"])["parent"] == (
            parent["id"]
        )
        await app._execute_audit_command("audit product threat unbind-task base 6 worker")
        unbound = json.loads(await app._manage_project(["threat", "show"]))
        assert (
            next(item for item in unbound["elements"] if item["id"] == task["id"])["parent"] is None
        )
        await app._manage_project(["threat", "remove", driver["id"]])
        copy = json.loads(await app._manage_project(["threat", "duplicate", "alternative", "Alt"]))
        assert copy["version"] == 1
        await app._manage_project(["threat", "select", "alternative"])
        assert json.loads(await app._manage_project(["threat", "show"])) == copy
        assert len(json.loads(await app._manage_project(["threat", "list"]))) == 2

    asyncio.run(exercise())


@pytest.mark.parametrize("name", ["../outside", "/absolute", ".", "a/b", "a b", ""])
def test_named_project_rejects_unsafe_names(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="project name"):
        Projects(tmp_path / "projects").load(name)


def test_project_del_removes_active_project_and_its_firmware(
    tmp_path: Path,
) -> None:
    root = tmp_path / "source"
    _make_project(root)
    loaded = asyncio.run(load_project(FakeProjectRpc(), root, "camelot"))
    from silicore_dashboard.audit import ProjectContext

    projects = Projects(tmp_path / "projects")
    saved = projects.create("device", "1", ProjectContext.from_loaded(loaded, "now"))
    firmware = saved.firmware / "test.bin"
    firmware.write_bytes(b"project firmware")
    app = SilicoreDashboardApp("ws://127.0.0.1:1")
    app._append_output = Mock()
    app._projects = projects

    async def delete_active_project() -> None:
        await app._manage_project(["--load", "device"])
        result = await app._manage_project(["del", "device"])

        assert result == "Deleted project device and its local data."
        assert app._saved_project is None
        assert not saved.directory.exists()
        assert not firmware.exists()
        assert app._firmware_workspace.root == app._standalone_workspace

    asyncio.run(delete_active_project())


def test_removed_product_import_reports_usage_offline(tmp_path: Path) -> None:
    app = SilicoreDashboardApp("ws://127.0.0.1:1")
    app._append_output = Mock()
    app.client.request = Mock(side_effect=AssertionError("unexpected RPC"))  # type: ignore[method-assign]
    source = tmp_path / "old.sqlite"

    asyncio.run(app.execute_command(shlex.join(["project", "--import-product", str(source)])))

    message = app._append_output.call_args
    assert message.kwargs == {"error": True}
    assert message.args[0].startswith("Usage: project")
    assert not source.exists()
    app.client.request.assert_not_called()  # type: ignore[attr-defined]


def test_named_project_rejects_symlinked_directory_and_firmware(tmp_path: Path) -> None:
    root = tmp_path / "sources"
    _make_project(root)
    loaded = asyncio.run(load_project(FakeProjectRpc(), root, "camelot"))
    from silicore_dashboard.audit import ProjectContext

    projects = Projects(tmp_path / "projects")
    saved = projects.create("safe", "1", ProjectContext.from_loaded(loaded, "2026-01-01"))
    (projects.root / "linked").symlink_to(saved.directory, target_is_directory=True)
    with pytest.raises(ValueError, match="symbolic link"):
        projects.load("linked")
    saved.firmware.rmdir()
    saved.firmware.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError, match="not a link"):
        projects.load("safe")


@pytest.mark.parametrize("size", [(160, 55), (80, 35)])
@pytest.mark.parametrize("policy,control", [("default", "unknown"), ("compromised", "controlled")])
def test_project_tab_creates_initial_policy_and_reloads_project(
    tmp_path: Path,
    size: tuple[int, int],
    policy: str,
    control: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Creation sets an initial policy; edits remain available through the prompt."""
    root = tmp_path / "sample project"
    _make_project(root)
    monkeypatch.setenv("HOME", str(tmp_path))
    database = tmp_path / ".silicore-toolkit/projects/device-a/project.sqlite"

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1", firmware_workspace=tmp_path / "firmware")
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            app.query_one("#central-tabs", TabbedContent).active = "project-tab"
            await pilot.pause()

            async def click(selector: str) -> None:
                button = app.query_one(selector, Button)
                await pilot.pause(0.1)
                button.scroll_visible(animate=False, force=True, immediate=True)
                await pilot.pause(0.1)
                assert await pilot.click(selector)
                await pilot.pause(0.2)

            app.query_one("#project-create-section", Collapsible).collapsed = False
            await click("#project-managed-create")
            assert "load an RTOS project first" in str(
                app.query_one("#project-status", Static).render()
            )
            rpc = FakeProjectRpc()
            app.client.request = rpc.request  # type: ignore[method-assign]
            app._connected = True
            await app.execute_command(shlex.join(["project", str(root), "camelot"]))
            assert app._audit.project is not None
            tabs = app.query_one("#central-tabs", TabbedContent)
            tabs.active = "central-output"
            await pilot.pause()
            tabs.active = "project-tab"
            await pilot.pause()
            app.query_one("#project-managed-name", Input).value = "device-a"
            app.query_one("#project-managed-version", Input).value = "v1"
            app.query_one("#project-initial-policy", Select).value = policy
            await click("#project-managed-create")
            assert database.exists()
            first = store.load_threat_models(database)[0]
            assert first.model_id == "initial"
            assert app._saved_project is not None
            assert current_threat_model(app._saved_project) == first
            assert first.components[0].trust == "trusted"
            assert first.components[2].controllability == control
            assert not app.query("#project-component-section")
            assert not app.query("#project-firmware-section")
            await app.execute_command(
                "audit product threat set initial 1 application hello trusted unknown"
            )
            assert store.load_threat_models(database)[-1].version == 2
            assert store.load_threat_models(database)[-1].components[2].trust == "trusted"
            shown = json.loads(await app._manage_project(["--show-threats-model"]))
            assert shown["model"]["model_id"] == "initial"
            assert shown["model"]["version"] == 2
            app._audit.clear_project()
            tabs.active = "project-tab"
            await app.query_one(ProjectPanel).refresh_project()
            app.query_one("#project-saved", Select).value = "device-a"
            rpc = FakeProjectRpc()
            app.client.request = rpc.request  # type: ignore[method-assign]
            await click("#project-saved-load")
            assert app._audit.project is not None
            assert app._audit.project.local_root == str(root)
            assert rpc.methods.count("rtos.project.commit") == 1
            assert "reloaded" in str(app.query_one("#project-status", Static).render()).lower()
            assert store.load_threat_models(database)[-1].version == 2

    asyncio.run(exercise())


def test_project_creation_reports_initial_policy_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "source"
    _make_project(root)
    monkeypatch.setenv("HOME", str(tmp_path))
    loaded = asyncio.run(load_project(FakeProjectRpc(), root, "camelot"))

    async def fail_policy(args: list[str], path: Path | None) -> str:
        raise ValueError("model creation failed")

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1")
        app._audit.set_project(loaded)
        async with app.run_test(size=(160, 55)) as pilot:
            app.query_one("#central-tabs", TabbedContent).active = "project-tab"
            await pilot.pause()
            panel = app.query_one(ProjectPanel)
            panel._command = fail_policy
            app.query_one("#project-create-section", Collapsible).collapsed = False
            app.query_one("#project-managed-name", Input).value = "device"
            app.query_one("#project-managed-version", Input).value = "1"
            app.query_one("#project-managed-create", Button).press()
            await until(pilot, lambda: bool(str(app.query_one("#project-status", Static).render())))
            status = str(app.query_one("#project-status", Static).render())
            assert "was created, but its initial policy failed" in status
            assert "create it via the prompt" in status
            assert app._saved_project is not None
            assert store.load_threat_models(app._saved_project.database) == ()

    asyncio.run(exercise())


def test_project_creation_reports_initial_selection_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "source"
    _make_project(root)
    monkeypatch.setenv("HOME", str(tmp_path))
    loaded = asyncio.run(load_project(FakeProjectRpc(), root, "camelot"))

    async def exercise() -> None:
        app = SilicoreDashboardApp("ws://127.0.0.1:1")
        app._audit.set_project(loaded)
        async with app.run_test(size=(160, 55)) as pilot:
            app.query_one("#central-tabs", TabbedContent).active = "project-tab"
            await pilot.pause()
            panel = app.query_one(ProjectPanel)
            manage = panel._manage

            async def fail_selection(args: list[str]) -> str:
                if args[0] == "select-threat-model":
                    raise ValueError("selection failed")
                return await manage(args)

            panel._manage = fail_selection
            app.query_one("#project-create-section", Collapsible).collapsed = False
            app.query_one("#project-managed-name", Input).value = "device"
            app.query_one("#project-managed-version", Input).value = "1"
            app.query_one("#project-managed-create", Button).press()
            await until(pilot, lambda: bool(str(app.query_one("#project-status", Static).render())))
            status = str(app.query_one("#project-status", Static).render())
            assert "model initial were created, but selection failed" in status
            assert app._saved_project is not None
            assert store.load_threat_models(app._saved_project.database)[0].model_id == "initial"
            assert current_threat_model(app._saved_project) is None

    asyncio.run(exercise())


def test_supported_project_types_follow_the_shared_registry() -> None:
    """The client advertises exactly the project types the rtos command supports."""
    assert supported_project_types() == ("camelot", "zephyr")


def _make_zephyr_build(root: Path) -> None:
    for relative in zephyr.REQUIRED:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(ZEPHYR_BUILD if relative == zephyr.PROJECT_FILE else b"artifact")


def test_zephyr_project_transfers_only_manifest_files_and_keeps_identity(tmp_path: Path) -> None:
    """Zephyr uses the generic client transfer and preserves digests without a static table."""
    root = tmp_path / "build"
    _make_zephyr_build(root)
    (root / "zephyr/zephyr_pre0.elf").write_bytes(b"not final")
    rpc = FakeProjectRpc(rtos="zephyr")
    result = asyncio.run(load_project(rpc, root, "zephyr"))
    assert rpc.methods[0] == "rtos.project.begin"
    assert rpc.methods[-1] == "rtos.project.commit"
    assert result.files == zephyr.REQUIRED
    assert result.task_names == ()
    assert result.snapshot["selected_rtos"] == "zephyr"
    assert result.description.name == "blinky"
    assert result.description.components[1].revision == "4.5.99"
    assert all(component.sources is None for component in result.description.components)
    for artifact in result.artifacts:
        content = (root / artifact.path).read_bytes()
        assert bytes(rpc.files[artifact.path]) == content
        assert artifact.sha256 == hashlib.sha256(content).hexdigest()


def test_dashboard_zephyr_project_populates_audit_context(tmp_path: Path) -> None:
    """No RTOS branch in the dashboard is needed to load Zephyr and record its audit identity."""
    _make_zephyr_build(tmp_path)
    app = SilicoreDashboardApp("ws://127.0.0.1:1234")
    app._connected = True
    rpc = FakeProjectRpc(rtos="zephyr")
    app.client.request = rpc.request  # type: ignore[method-assign]
    app._append_output = Mock()
    asyncio.run(app.execute_command(f'project "{tmp_path}" zephyr'))
    project = app._audit.project
    assert project is not None
    assert project.rtos == "zephyr"
    assert project.description.name == "blinky"
    assert len(project.artifacts) == len(zephyr.REQUIRED)
    assert project.to_json()["rtos"] == "zephyr"
    messages = [call.args[0] for call in app._append_output.call_args_list]
    assert any(message.startswith("Loaded zephyr project") for message in messages)


def test_invalid_zephyr_declaration_fails_before_rpc(tmp_path: Path) -> None:
    """The client reports malformed YAML at the same boundary as Camelot declarations."""
    (tmp_path / zephyr.PROJECT_FILE).write_bytes(b"version: [")
    rpc = FakeProjectRpc(rtos="zephyr")
    with pytest.raises(ProjectLoadError, match="invalid build_info.yml"):
        asyncio.run(load_project(rpc, tmp_path, "zephyr"))
    assert rpc.requests == []


def test_load_project_streams_manifest_files_and_commits(tmp_path: Path) -> None:
    """The declaration is sent first, then every manifest file, chunked, then commit."""
    root = tmp_path / "blinky project"
    _make_project(root)
    rpc = FakeProjectRpc(chunk_size=7)
    lines: list[str] = []

    result = asyncio.run(load_project(rpc, root, "camelot", progress=lines.append))

    assert rpc.methods[0] == "rtos.project.begin"
    assert rpc.methods[-1] == "rtos.project.commit"
    assert "rtos.project.abort" not in rpc.methods
    put_paths = [params["path"] for method, params in rpc.requests if method.endswith(".put")]
    assert put_paths[0] == "project.toml"
    expected = project_manifest("camelot", PROJECT).required + (KCONFIG,)
    assert set(put_paths) == set(expected)
    assert bytes(rpc.files["project.toml"]) == PROJECT
    assert len(rpc.files["project.toml"]) > rpc.chunk_size  # chunked in several puts
    for path in expected[1:]:
        assert bytes(rpc.files[path]) == (root / path).read_bytes()
    assert result.rtos == "camelot"
    assert result.local_root == root.resolve()
    assert result.server_path == rpc.server_path
    assert set(result.files) == set(expected)
    assert result.task_names == ("blinky",)
    assert lines[0] == "Uploading project.toml"
    assert len(lines) == len(expected)


def test_load_project_records_identity_and_digests_of_what_was_sent(tmp_path: Path) -> None:
    """Every transferred file is identified by the SHA-256 of the bytes the server received."""
    root = tmp_path / "project"
    _make_project(root)
    rpc = FakeProjectRpc(chunk_size=5)

    result = asyncio.run(load_project(rpc, root, "camelot"))

    assert result.files[0] == "project.toml"
    for artifact in result.artifacts:
        sent = bytes(rpc.files[artifact.path])
        assert artifact.size == len(sent)
        assert artifact.sha256 == hashlib.sha256(sent).hexdigest()
    assert result.description == DEFAULT_PROJECT_REGISTRY.describe("camelot", PROJECT)


@pytest.mark.parametrize(
    "project", [b"[kernel\n", b"[kernel]\nscm.git.uri = 1\n", b"[application.a]\n"]
)
def test_load_project_rejects_an_invalid_declaration_before_any_rpc(
    tmp_path: Path, project: bytes
) -> None:
    """A malformed project.toml fails locally, without staging anything."""
    (tmp_path / "project.toml").write_bytes(project)
    rpc = FakeProjectRpc()
    with pytest.raises(ProjectLoadError, match="invalid project.toml"):
        asyncio.run(load_project(rpc, tmp_path, "camelot"))
    assert rpc.requests == []


def test_load_project_rejects_a_declaration_changed_while_uploading(tmp_path: Path) -> None:
    """The described identity must be the declaration the server received."""
    root = tmp_path / "project"
    _make_project(root)
    rpc = FakeProjectRpc(chunk_size=len(PROJECT) + 64)
    request = rpc.request

    async def edit_then_request(
        method: str, params: dict[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        if method == "rtos.project.begin":
            (root / "project.toml").write_bytes(PROJECT.replace(b"hello", b"hallo"))
        return await request(method, params, timeout)

    rpc.request = edit_then_request  # type: ignore[method-assign]
    with pytest.raises(ProjectLoadError, match="changed while uploading: project.toml"):
        asyncio.run(load_project(rpc, root, "camelot"))
    assert rpc.aborted


def test_load_project_transfers_empty_required_files(tmp_path: Path) -> None:
    """A zero-byte artifact completes with a single empty chunk."""
    root = tmp_path / "project"
    _make_project(root)
    header = "output/build/kernel/kernel/include/sentry/managers/task_metadata.h"
    (root / header).write_bytes(b"")
    rpc = FakeProjectRpc()

    result = asyncio.run(load_project(rpc, root, "camelot"))

    assert bytes(rpc.files[header]) == b""
    assert header in result.files


def test_load_project_rejects_unsupported_types_before_any_rpc(tmp_path: Path) -> None:
    """Unknown project types fail locally, naming the supported ones."""
    rpc = FakeProjectRpc()
    with pytest.raises(ProjectLoadError, match="supported: camelot"):
        asyncio.run(load_project(rpc, tmp_path, "freertos"))
    assert rpc.requests == []


def test_load_project_requires_the_local_declaration(tmp_path: Path) -> None:
    """A missing root or declaration file fails before contacting the server."""
    rpc = FakeProjectRpc()
    with pytest.raises(ProjectLoadError, match="not a directory"):
        asyncio.run(load_project(rpc, tmp_path / "absent", "camelot"))
    with pytest.raises(ProjectLoadError, match="project.toml"):
        asyncio.run(load_project(rpc, tmp_path, "camelot"))
    assert rpc.requests == []


def test_load_project_reports_missing_required_files_and_aborts(tmp_path: Path) -> None:
    """Every missing manifest file is reported at once and the transfer is aborted."""
    root = tmp_path / "project"
    _make_project(
        root,
        skip=(
            "output/build/camelot_private/layout.json",
            "output/build/camelot_private/sample-c-app.elf",
        ),
    )
    rpc = FakeProjectRpc()
    with pytest.raises(ProjectLoadError) as error:
        asyncio.run(load_project(rpc, root, "camelot"))
    assert "layout.json" in str(error.value) and "sample-c-app.elf" in str(error.value)
    assert rpc.aborted


@pytest.mark.parametrize(
    "kconfigs",
    [
        (),
        (KCONFIG, "output/build/kernel/subprojects/kconfig-2.0/generated_kconfig.json"),
    ],
)
def test_load_project_requires_exactly_one_kconfig(
    tmp_path: Path, kconfigs: tuple[str, ...]
) -> None:
    """Zero or several generated Kconfig files fail explicitly and abort the transfer."""
    root = tmp_path / "project"
    _make_project(root, kconfigs=kconfigs)
    rpc = FakeProjectRpc()
    with pytest.raises(ProjectLoadError, match="exactly one file"):
        asyncio.run(load_project(rpc, root, "camelot"))
    assert rpc.aborted


def test_load_project_aborts_when_the_server_rejects_a_chunk(tmp_path: Path) -> None:
    """A server-side transfer rejection propagates after aborting the staging."""
    root = tmp_path / "project"
    _make_project(root)
    rpc = FakeProjectRpc(fail={"rtos.project.put": RpcError(-32000, "staging full")})
    with pytest.raises(RpcError, match="staging full"):
        asyncio.run(load_project(rpc, root, "camelot"))
    assert rpc.aborted


def test_load_project_never_aborts_once_commit_started(tmp_path: Path) -> None:
    """Failed commits stay frozen on the server because GDB may reference their files."""
    root = tmp_path / "project"
    _make_project(root)
    rpc = FakeProjectRpc(fail={"rtos.project.commit": RpcError(-32000, "no kernel ELF")})
    with pytest.raises(RpcError, match="no kernel ELF"):
        asyncio.run(load_project(rpc, root, "camelot"))
    assert not rpc.aborted
    assert "rtos.project.abort" not in rpc.methods


def test_load_project_rejects_an_unconfirmed_snapshot(tmp_path: Path) -> None:
    """A commit answer that does not confirm loading is an explicit failure."""
    root = tmp_path / "project"
    _make_project(root)
    rpc = FakeProjectRpc()
    rpc.commit_result = {"schema_version": 1, "loaded": False, "project_path": None}
    with pytest.raises(ProjectLoadError, match="did not confirm"):
        asyncio.run(load_project(rpc, root, "camelot"))
    assert not rpc.aborted


def test_dashboard_project_command_loads_and_summarizes(tmp_path: Path) -> None:
    """The project command transfers through the client RPC and reports the result."""
    root = tmp_path / "blinky project"
    _make_project(root)
    app = SilicoreDashboardApp("ws://127.0.0.1:1234")
    app._connected = True
    rpc = FakeProjectRpc()
    app.client.request = rpc.request  # type: ignore[method-assign]
    app._append_output = Mock()

    asyncio.run(app.execute_command(f'project "{root}" camelot'))

    assert rpc.methods[-1] == "rtos.project.commit"
    project = app._audit.project
    assert project is not None
    assert project.local_root == str(root.resolve())
    assert [component.name for component in project.description.components] == [
        "kernel",
        "runtime",
        "hello",
        "sample_c_app",
    ]
    messages = [call.args[0] for call in app._append_output.call_args_list]
    assert any(message.startswith("Loaded camelot project") for message in messages)
    assert any("tasks: blinky" in message for message in messages)
    assert not any("Audit context changed" in message for message in messages)

    app._agent = Mock(session=object())
    app.client.request = FakeProjectRpc().request  # type: ignore[method-assign]
    asyncio.run(app.execute_command(f'project "{root}" camelot'))
    messages = [call.args[0] for call in app._append_output.call_args_list]
    assert messages[-1].startswith("Audit context changed: use /new")


def test_dashboard_project_command_reports_usage_errors(tmp_path: Path) -> None:
    """Wrong arities show the usage with the supported types, without any RPC."""
    app = SilicoreDashboardApp("ws://127.0.0.1:1234")
    app._connected = True
    rpc = FakeProjectRpc()
    app.client.request = rpc.request  # type: ignore[method-assign]
    app._append_output = Mock()

    asyncio.run(app.execute_command("project"))

    assert rpc.requests == []
    messages = [call.args[0] for call in app._append_output.call_args_list]
    assert any("Usage: project <path> <type>" in message for message in messages)
