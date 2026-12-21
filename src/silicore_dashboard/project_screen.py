# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Project and threat-model forms backed by dashboard product commands."""

from collections.abc import Awaitable, Callable
import json
from pathlib import Path
import sqlite3

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Checkbox, Collapsible, Input, RichLog, Select, Static

from .analysis import AnalysisError
from .audit import ProjectContext
from .display import format_structure
from .llm.store import StoreError
from .rpc import RpcError
from .projects import SavedProject

ProductCommand = Callable[[list[str], Path | None], Awaitable[str]]
ProjectCommand = Callable[[list[str]], Awaitable[str]]


class ProjectPanel(Vertical):
    """Configure threat assumptions through the existing product command pipeline."""

    DEFAULT_CSS = """
    ProjectPanel { height: auto; }
    ProjectPanel Input, ProjectPanel Select { width: 100%; }
    ProjectPanel Collapsible { height: auto; }
    ProjectPanel .project-row { height: 3; }
    ProjectPanel .project-row Button { width: 1fr; min-width: 0; }
    ProjectPanel #project-status, ProjectPanel #project-context {
        height: auto; min-height: 1;
    }
    ProjectPanel #project-model-view, ProjectPanel #project-details-view,
    ProjectPanel #project-firmware-view {
        height: 12; min-height: 5;
    }
    """

    def __init__(
        self,
        command: ProductCommand,
        project: Callable[[], ProjectContext | None],
        product_path: Callable[[], Path | None],
        manage: ProjectCommand,
        saved_project: Callable[[], SavedProject | None],
    ) -> None:
        super().__init__()
        self._command = command
        self._project = project
        self._product_path = product_path
        self._manage = manage
        self._saved_project = saved_project
        self._models: dict[str, tuple[str, int]] = {}
        self._components: dict[str, tuple[str, str, str, str]] = {}
        self._models_product: Path | None = None
        self._firmware_project: Path | None = None
        self._firmware_executables: dict[str, tuple[str, str, str]] = {}
        self._firmware_links: set[str] = set()
        self._busy = False

    def compose(self) -> ComposeResult:
        """Create project, product and threat-model controls."""
        yield Static(
            "Load an RTOS project with the project command.", id="project-context", markup=False
        )
        yield Static("", id="project-status", markup=False)
        with Collapsible(title="Named projects", id="project-managed-section", collapsed=False):
            yield Select[str]([], prompt="Select a saved project", id="project-saved")
            with Horizontal(classes="project-row"):
                yield Button("Refresh", id="project-saved-refresh")
                yield Button("Load", id="project-saved-load")
            yield Input(placeholder="Project name", id="project-managed-name")
            yield Input(placeholder="Product version", id="project-managed-version")
            yield Button("Create project", id="project-managed-create")
            yield Input(placeholder="Existing LLM journal path", id="project-import-path")
            yield Button("Import LLM", id="project-import-llm")
        with Collapsible(title="Saved RTOS details", id="project-details-section", collapsed=True):
            yield Button("Show saved details", id="project-details-show")
            yield RichLog(id="project-details-view", wrap=True, markup=False)
        with Collapsible(
            title="Project firmware associations", id="project-firmware-section", collapsed=True
        ):
            yield Button("Refresh ELF and firmware inventory", id="project-firmware-refresh")
            yield Select[str]([], prompt="Select a declared ELF", id="project-firmware-elf")
            yield Button("Import selected ELF", id="project-firmware-import")
            yield Select[str]([], prompt="Select a firmware image", id="project-firmware-image")
            yield Input(placeholder="Analysis provider (optional)", id="project-firmware-provider")
            yield Button("Link selected ELF and image", id="project-firmware-link")
            yield Select[str]([], prompt="Select a saved association", id="project-firmware-saved")
            yield Button("Attach association as evidence", id="project-firmware-attach")
            with Collapsible(
                title="Inspect associated analysis",
                id="project-firmware-navigation",
                collapsed=True,
            ):
                yield Input(
                    value="0", placeholder="Function page offset", id="project-firmware-offset"
                )
                yield Button("Show associated functions", id="project-firmware-functions")
                yield Input(
                    placeholder="Function address (optional for review)",
                    id="project-firmware-function",
                )
                yield Button("Open linked reverse review", id="project-firmware-review")
                yield Input(placeholder="Instruction address", id="project-firmware-instruction")
                yield Input(placeholder="Local SVD path (optional)", id="project-firmware-svd")
                yield Input(
                    placeholder="Authorized source path (optional)", id="project-firmware-source"
                )
                yield Button("Attach instruction correlation", id="project-firmware-correlate")
            yield RichLog(id="project-firmware-view", wrap=True, markup=False)
        with Collapsible(title="Create threat model", id="project-create-section", collapsed=False):
            yield Input(placeholder="Model ID", id="project-new-id")
            yield Input(placeholder="Model name", id="project-new-name")
            yield Checkbox("Assume applications are attacker-controlled", id="project-compromised")
            yield Button("Create model", id="project-model-create", variant="primary")
        with Collapsible(
            title="Review threat models", id="project-review-section", collapsed=False
        ):
            yield Select[str]([], prompt="Select a model revision", id="project-model")
            yield Button("Refresh models", id="project-model-refresh")
            yield RichLog(id="project-model-view", wrap=True, markup=False, auto_scroll=False)
        with Collapsible(
            title="Edit component assumption", id="project-component-section", collapsed=True
        ):
            yield Select[str]([], prompt="Select a component", id="project-component")
            yield Select[str](
                [("Trusted", "trusted"), ("Untrusted", "untrusted"), ("Unknown", "unknown")],
                prompt="Trust",
                id="project-trust",
            )
            yield Select[str](
                [
                    ("Controlled", "controlled"),
                    ("Not controlled", "not_controlled"),
                    ("Unknown", "unknown"),
                ],
                prompt="Attacker control",
                id="project-control",
            )
            yield Button("Save assumption", id="project-component-save")
        with Collapsible(
            title="Declare a task assignment", id="project-task-section", collapsed=True
        ):
            yield Static("Auditor assertion only; task identity is not verified.")
            yield Input(placeholder="Task name", id="project-task-name")
            yield Select[str]([], prompt="Select an application", id="project-task-app")
            with Horizontal(classes="project-row"):
                yield Button("Bind task", id="project-task-bind")
                yield Button("Unbind task", id="project-task-unbind")
        with Collapsible(title="Duplicate model", id="project-copy-section", collapsed=True):
            yield Input(placeholder="New model ID", id="project-copy-id")
            yield Input(placeholder="New model name", id="project-copy-name")
            yield Button("Duplicate", id="project-model-duplicate")

    def _status(self, message: str) -> None:
        self.query_one("#project-status", Static).update(message)

    def project_changed(self) -> None:
        """Invalidate all displayed selections when a different project is selected."""
        self._models_product = None
        self._models.clear()
        self._firmware_project = None
        self._firmware_executables.clear()
        self._firmware_links.clear()
        self.query_one("#project-firmware-provider", Input).value = ""
        for selector in (
            "#project-firmware-function",
            "#project-firmware-instruction",
            "#project-firmware-svd",
            "#project-firmware-source",
        ):
            self.query_one(selector, Input).value = ""
        self.query_one("#project-firmware-offset", Input).value = "0"
        self._clear_model()
        self.query_one("#project-details-view", RichLog).clear()
        self.query_one("#project-firmware-view", RichLog).clear()
        with self.prevent(Select.Changed):
            self.query_one("#project-model", Select).set_options([])
            self.query_one("#project-firmware-elf", Select).set_options([])
            self.query_one("#project-firmware-image", Select).set_options([])
            self.query_one("#project-firmware-saved", Select).set_options([])
        self.query_one("#project-context", Static).update(
            "Project changed; refresh the Project tab."
        )

    def _input(self, selector: str) -> str:
        value = self.query_one(selector, Input).value.strip()
        if not value:
            raise ValueError(f"{self.query_one(selector, Input).placeholder} is required")
        return value

    def _selected(self) -> tuple[str, int]:
        value = self.query_one("#project-model", Select).value
        if not isinstance(value, str) or value not in self._models:
            raise ValueError("select a threat model revision")
        return self._models[value]

    def _component(self) -> tuple[str, str, str, str]:
        value = self.query_one("#project-component", Select).value
        if not isinstance(value, str) or value not in self._components:
            raise ValueError("select a component")
        return self._components[value]

    async def refresh_project(self) -> None:
        """Refresh loaded project and saved model revisions when the tab is opened."""
        project = self._project()
        saved = self._saved_project()
        product = self._product_path()
        self.query_one("#project-context", Static).update(
            (
                f"RTOS project: {project.rtos} · {project.local_root}"
                if project
                else (
                    f"Historical RTOS project: {saved.snapshot['rtos']} · "
                    f"{saved.snapshot['local_root']}\n"
                    "Not verified against the current target; source access is not authorized."
                    if saved is not None
                    else "No RTOS project loaded."
                )
            )
            + (f"\nProject: {saved.name}" if saved else "")
            + (f"\nProduct journal: {product}" if product else "\nNo product journal open.")
        )
        if project is not None:
            for selector, value in (
                ("#project-managed-name", project.description.name),
                ("#project-managed-version", project.description.version),
            ):
                field = self.query_one(selector, Input)
                if not field.value and value:
                    field.value = value
        try:
            await self._refresh_saved()
        except (OSError, ValueError, StoreError, sqlite3.Error) as error:
            self._status(f"Error listing projects: {error}")
            return
        if product is None:
            self._models_product = None
            self._models.clear()
            self._clear_model()
            with self.prevent(Select.Changed):
                self.query_one("#project-model", Select).set_options([])
            self._status("Create or load a named project.")
            return
        try:
            await self._refresh_models()
            self._status("Select a model revision or create one from the loaded RTOS project.")
        except (OSError, ValueError, StoreError, sqlite3.Error) as error:
            self._models_product = None
            self._models.clear()
            self._clear_model()
            with self.prevent(Select.Changed):
                self.query_one("#project-model", Select).set_options([])
            self._status(f"Error: {error}")

    async def _refresh_saved(self) -> None:
        data: object = json.loads(await self._manage(["--list"]))
        if not isinstance(data, list) or not all(isinstance(item, str) for item in data):
            raise ValueError("invalid project list")
        selector = self.query_one("#project-saved", Select)
        saved = self._saved_project()
        with self.prevent(Select.Changed):
            selector.set_options([(name, name) for name in data])
            selector.value = saved.name if saved is not None and saved.name in data else Select.NULL

    async def _refresh_firmware(self, *, select_image: str | None = None) -> None:
        self._firmware_project = None
        self._firmware_executables.clear()
        self._firmware_links.clear()
        self.query_one("#project-firmware-view", RichLog).clear()
        with self.prevent(Select.Changed):
            self.query_one("#project-firmware-elf", Select).set_options([])
            self.query_one("#project-firmware-image", Select).set_options([])
            self.query_one("#project-firmware-saved", Select).set_options([])
        saved = self._saved_project()
        if saved is None:
            raise ValueError("load a named project first")
        data: object = json.loads(await self._manage(["--firmware"]))
        if not isinstance(data, dict):
            raise ValueError("invalid project firmware inventory")
        executables, images, links = data.get("executables"), data.get("images"), data.get("links")
        if not all(isinstance(value, list) for value in (executables, images, links)):
            raise ValueError("invalid project firmware inventory")
        assert isinstance(executables, list) and isinstance(images, list)
        assert isinstance(links, list)
        options: list[tuple[str, str]] = []
        for item in executables:
            if not isinstance(item, dict):
                raise ValueError("invalid project executable")
            kind, name, path = item.get("kind"), item.get("component"), item.get("path")
            if not all(isinstance(value, str) for value in (kind, name, path)):
                raise ValueError("invalid project executable identity")
            assert isinstance(kind, str) and isinstance(name, str) and isinstance(path, str)
            key = json.dumps([kind, name, path])
            self._firmware_executables[key] = (kind, name, path)
            options.append((f"{kind} / {name}: {path}", key))
        image_options: list[tuple[str, str]] = []
        for image in images:
            if not isinstance(image, dict) or not isinstance(image.get("image_id"), str):
                raise ValueError("invalid firmware image identity")
            if image.get("status") == "unavailable":
                continue
            image_id = image["image_id"]
            image_options.append((image_id, image_id))
        link_options: list[tuple[str, str]] = []
        for link in links:
            if not isinstance(link, dict) or type(link.get("id")) is not int:
                raise ValueError("invalid project firmware link")
            key = str(link["id"])
            self._firmware_links.add(key)
            label = (
                f"#{key} {link.get('kind')}/{link.get('component')} "
                f"image {link.get('image_id')} ({link.get('status')}, "
                f"analysis {link.get('analysis_status')})"
            )
            link_options.append((label, key))
        if self._saved_project() != saved:
            raise ValueError("project changed; refresh the firmware inventory")
        with self.prevent(Select.Changed):
            self.query_one("#project-firmware-elf", Select).set_options(options)
            self.query_one("#project-firmware-image", Select).set_options(image_options)
            image_selector = self.query_one("#project-firmware-image", Select)
            if select_image is not None and any(
                image_id == select_image for _, image_id in image_options
            ):
                image_selector.value = select_image
            self.query_one("#project-firmware-saved", Select).set_options(link_options)
        self._firmware_project = saved.database.resolve()
        view = self.query_one("#project-firmware-view", RichLog)
        view.clear()
        view.write(format_structure(data))

    def _clear_model(self) -> None:
        self._components.clear()
        with self.prevent(Select.Changed):
            self.query_one("#project-component", Select).set_options([])
            self.query_one("#project-task-app", Select).set_options([])
        self.query_one("#project-model-view", RichLog).clear()

    async def _refresh_models(self, selected: tuple[str, int] | None = None) -> None:
        product = self._product_path()
        if product is None:
            raise ValueError("create or open a product journal first")
        if selected is None and self._models_product == product:
            try:
                selected = self._selected()
            except ValueError:
                selected = None
        data: object = json.loads(await self._command(["threat", "list"], product))
        if self._product_path() != product:
            raise ValueError("product changed; reopen the project tab")
        if not isinstance(data, list):
            raise ValueError("invalid threat model list")
        models: dict[str, tuple[str, int]] = {}
        options = []
        for item in data:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("id"), str)
                or type(item.get("version")) is not int
                or not isinstance(item.get("name"), str)
            ):
                raise ValueError("invalid threat model list entry")
            key = json.dumps([item["id"], item["version"]])
            models[key] = (item["id"], item["version"])
            options.append((Text(f'{item["name"]} · {item["id"]} v{item["version"]}'), key))
        self._models = models
        self._models_product = product
        selector = self.query_one("#project-model", Select)
        selected_key = next((key for key, value in models.items() if value == selected), None)
        with self.prevent(Select.Changed):
            selector.set_options(options)
            selector.value = selected_key if selected_key is not None else Select.NULL
        self._clear_model()
        if selected_key is not None:
            await self._show_model()

    async def _show_model(self) -> None:
        product = self._current_product()
        model_id, version = self._selected()
        data: object = json.loads(
            await self._command(["threat", "show", model_id, str(version)], product)
        )
        if self._product_path() != product:
            raise ValueError("product changed; reopen the project tab")
        value = self.query_one("#project-model", Select).value
        if not isinstance(value, str) or self._models.get(value) != (model_id, version):
            return
        if not isinstance(data, dict) or not isinstance(data.get("model"), dict):
            raise ValueError("invalid threat model result")
        components = data["model"].get("components")
        if not isinstance(components, list):
            raise ValueError("invalid threat model components")
        options = []
        applications = []
        entries: dict[str, tuple[str, str, str, str]] = {}
        for item in components:
            if not isinstance(item, dict) or not all(
                isinstance(item.get(field), str)
                for field in ("kind", "name", "trust", "controllability")
            ):
                raise ValueError("invalid threat model component")
            kind, name = item["kind"], item["name"]
            key = json.dumps([kind, name])
            entries[key] = (kind, name, item["trust"], item["controllability"])
            options.append((Text(f"{kind}: {name}"), key))
            if kind == "application":
                applications.append((Text(name), name))
        self._components = entries
        with self.prevent(Select.Changed):
            self.query_one("#project-component", Select).set_options(options)
            self.query_one("#project-task-app", Select).set_options(applications)
            self.query_one("#project-trust", Select).value = Select.NULL
            self.query_one("#project-control", Select).value = Select.NULL
        view = self.query_one("#project-model-view", RichLog)
        view.clear()
        view.write(format_structure(data))

    async def on_select_changed(self, event: Select.Changed) -> None:
        """Display a selected revision or populate a component's classifications."""
        if event.select.id == "project-model":
            event.stop()
            self._clear_model()
            if event.value is Select.NULL:
                return
            try:
                await self._show_model()
                self._status("Assumptions only; task assignments are not verified.")
            except (OSError, ValueError, StoreError, sqlite3.Error) as error:
                self._status(f"Error: {error}")
        elif event.select.id == "project-component":
            event.stop()
            if event.value is Select.NULL:
                return
            _, _, trust, control = self._component()
            self.query_one("#project-trust", Select).value = trust
            self.query_one("#project-control", Select).value = control

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        """Execute the corresponding prompt command and refresh the form."""
        action = event.button.id
        if action is None or not action.startswith("project-"):
            return
        event.stop()
        if self._busy:
            self._status("Wait for the current project operation.")
            return
        self._busy = True
        try:
            await self._act(action)
        except (AnalysisError, OSError, ValueError, StoreError, sqlite3.Error, RpcError) as error:
            self._status(f"Error: {error}")
        finally:
            self._busy = False

    async def _act(self, action: str) -> None:
        if action == "project-firmware-refresh":
            await self._refresh_firmware()
            self._status(
                "Select an ELF and a firmware image; digest matches do not verify a target."
            )
            return
        if action == "project-firmware-link":
            saved = self._saved_project()
            if saved is None or saved.database.resolve() != self._firmware_project:
                raise ValueError("project changed; refresh the firmware inventory")
            executable = self.query_one("#project-firmware-elf", Select).value
            image = self.query_one("#project-firmware-image", Select).value
            if not isinstance(executable, str) or executable not in self._firmware_executables:
                raise ValueError("select a declared ELF")
            if not isinstance(image, str):
                raise ValueError("select a firmware image")
            provider = self.query_one("#project-firmware-provider", Input).value.strip()
            args = ["--firmware-link", *self._firmware_executables[executable], image]
            if provider:
                args.append(provider)
            await self._manage(args)
            await self._refresh_firmware()
            self._status("Association saved; artifact identity does not verify the target.")
            return
        if action == "project-firmware-import":
            saved = self._saved_project()
            if saved is None or saved.database.resolve() != self._firmware_project:
                raise ValueError("project changed; refresh the firmware inventory")
            executable = self.query_one("#project-firmware-elf", Select).value
            if not isinstance(executable, str) or executable not in self._firmware_executables:
                raise ValueError("select a declared ELF")
            result = json.loads(
                await self._manage(["--firmware-import", *self._firmware_executables[executable]])
            )
            image_id = result.get("image_id") if isinstance(result, dict) else None
            if not isinstance(image_id, str):
                raise ValueError("invalid project firmware import result")
            if self._saved_project() != saved:
                raise ValueError("project changed during import; refresh the firmware inventory")
            await self._refresh_firmware(select_image=image_id)
            self._status(
                f"ELF imported as {image_id}; select it and explicitly create an association."
            )
            return
        if action in (
            "project-firmware-attach",
            "project-firmware-functions",
            "project-firmware-review",
            "project-firmware-correlate",
        ):
            saved = self._saved_project()
            if saved is None or saved.database.resolve() != self._firmware_project:
                raise ValueError("project changed; refresh the firmware inventory")
            selected = self.query_one("#project-firmware-saved", Select).value
            if not isinstance(selected, str) or selected not in self._firmware_links:
                raise ValueError("select a saved firmware association")
            if action == "project-firmware-functions":
                offset = self._input("#project-firmware-offset")
                result = await self._manage(["--firmware-functions", selected, offset])
                view = self.query_one("#project-firmware-view", RichLog)
                view.clear()
                view.write(format_structure(json.loads(result)))
                self._status("Static analysis only; function names do not prove execution.")
                return
            if action == "project-firmware-review":
                args = ["--firmware-review", selected]
                function = self.query_one("#project-firmware-function", Input).value.strip()
                if function:
                    args.append(function)
                await self._manage(args)
                self._status("Linked review opened without target access.")
                return
            args = ["attach", "project-firmware", selected]
            if action == "project-firmware-correlate":
                args = [
                    "attach",
                    "project-correlate",
                    selected,
                    self._input("#project-firmware-function"),
                    self._input("#project-firmware-instruction"),
                ]
                for flag, selector in (
                    ("--svd", "#project-firmware-svd"),
                    ("--source", "#project-firmware-source"),
                ):
                    value = self.query_one(selector, Input).value.strip()
                    if value:
                        args.extend([flag, value])
            result = await self._command(args, self._firmware_project)
            self._status(result)
            return
        if action == "project-saved-refresh":
            await self._refresh_saved()
            self._status("Select a saved project.")
            return
        if action == "project-details-show":
            details: object = json.loads(await self._manage(["--show"]))
            view = self.query_one("#project-details-view", RichLog)
            view.clear()
            view.write(format_structure(details))
            self._status("Saved RTOS details are historical, not target verification.")
            return
        if action == "project-saved-load":
            selected = self.query_one("#project-saved", Select).value
            if not isinstance(selected, str):
                raise ValueError("select a saved project")
            await self._manage(["--load", selected])
            await self.refresh_project()
            return
        if action == "project-managed-create":
            await self._manage(
                [
                    "--create",
                    self._input("#project-managed-name"),
                    self._input("#project-managed-version"),
                ]
            )
            await self.refresh_project()
            return
        if action == "project-import-llm":
            await self._manage(["--import-llm", self._input("#project-import-path")])
            await self.refresh_project()
            return
        if action == "project-model-refresh":
            await self.refresh_project()
            return
        if action == "project-model-create":
            project = self._project()
            saved = self._saved_project()
            if project is None and saved is None:
                raise ValueError("load an RTOS project first")
            if project is not None:
                rtos, root = project.rtos, project.local_root
            else:
                assert saved is not None
                saved_rtos, saved_root = saved.snapshot["rtos"], saved.snapshot["local_root"]
                if not isinstance(saved_rtos, str) or not isinstance(saved_root, str):
                    raise ValueError("invalid saved RTOS project")
                rtos, root = saved_rtos, saved_root
            args = [
                "threat",
                "create",
                self._input("#project-new-id"),
                self._input("#project-new-name"),
                rtos,
                root,
            ]
            if self.query_one("#project-compromised", Checkbox).value:
                args.append("--compromised-applications")
        else:
            model_id, version = self._selected()
            args = ["threat"]
            if action == "project-component-save":
                kind, name, _, _ = self._component()
                trust = self.query_one("#project-trust", Select).value
                control = self.query_one("#project-control", Select).value
                if not isinstance(trust, str) or not isinstance(control, str):
                    raise ValueError("select trust and attacker control")
                args += ["set", model_id, str(version), kind, name, trust, control]
            elif action == "project-task-bind":
                application = self.query_one("#project-task-app", Select).value
                if not isinstance(application, str):
                    raise ValueError("select an application")
                args += [
                    "bind-task",
                    model_id,
                    str(version),
                    self._input("#project-task-name"),
                    application,
                ]
            elif action == "project-task-unbind":
                args += ["unbind-task", model_id, str(version), self._input("#project-task-name")]
            elif action == "project-model-duplicate":
                args += [
                    "duplicate",
                    model_id,
                    str(version),
                    self._input("#project-copy-id"),
                    self._input("#project-copy-name"),
                ]
            else:
                raise ValueError("unknown project action")
        result = await self._command(args, self._current_product())
        data: object = json.loads(result)
        if not isinstance(data, dict) or not isinstance(data.get("model"), dict):
            raise ValueError("invalid saved threat model")
        model_id, version = data["model"].get("model_id"), data["model"].get("version")
        if not isinstance(model_id, str) or type(version) is not int:
            raise ValueError("invalid saved threat model identity")
        if action == "project-model-create":
            self.query_one("#project-create-section", Collapsible).collapsed = True
        try:
            await self._refresh_models((model_id, version))
        except (OSError, ValueError, StoreError, sqlite3.Error) as error:
            self._status(f"Saved {model_id} revision {version}, but refresh failed: {error}")
            return
        self._status(f"Saved {model_id} revision {version}. Assumptions are not verified facts.")

    def _current_product(self) -> Path:
        current = self._product_path()
        if current is None or current != self._models_product:
            raise ValueError("product changed; reopen the project tab")
        return current
