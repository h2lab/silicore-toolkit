# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Simple project selection and initial threat-model creation."""

from collections.abc import Awaitable, Callable
import json
from pathlib import Path
import sqlite3

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Collapsible, Input, Select, Static

from .analysis import AnalysisError
from .audit import ProjectContext
from .llm.store import StoreError
from .projects import SavedProject
from .rpc import RpcError

ProductCommand = Callable[[list[str], Path | None], Awaitable[str]]
ProjectCommand = Callable[[list[str]], Awaitable[str]]


class ProjectPanel(Vertical):
    """Load a saved project or create one with an initial threat model."""

    DEFAULT_CSS = """
    ProjectPanel { height: auto; }
    ProjectPanel Input, ProjectPanel Select { width: 100%; }
    ProjectPanel Collapsible { height: auto; }
    ProjectPanel .project-row { height: 3; }
    ProjectPanel .project-row Button { width: 1fr; min-width: 0; }
    ProjectPanel #project-status, ProjectPanel #project-context { height: auto; min-height: 1; }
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
        self._busy = False

    def compose(self) -> ComposeResult:
        """Create the project selector and initial policy form."""
        yield Static(
            "Load an RTOS project with the project command.", id="project-context", markup=False
        )
        yield Static("", id="project-status", markup=False)
        yield Select[str]([], prompt="Select a saved project", id="project-saved")
        with Horizontal(classes="project-row"):
            yield Button("Refresh list", id="project-saved-refresh")
            yield Button("Reload project", id="project-saved-load", variant="primary")
        with Collapsible(title="Create project", id="project-create-section", collapsed=True):
            yield Static("First load the RTOS project with the project command.")
            yield Input(placeholder="Project name", id="project-managed-name")
            yield Input(placeholder="Product version", id="project-managed-version")
            yield Select[str](
                [
                    ("Default assumptions", "default"),
                    ("Applications compromised", "compromised"),
                ],
                value="default",
                allow_blank=False,
                id="project-initial-policy",
            )
            yield Button("Create project and policy", id="project-managed-create")
        yield Static(
            "Modify threat models and manage firmware with commands in the prompt.",
            markup=False,
        )

    def _status(self, message: str) -> None:
        self.query_one("#project-status", Static).update(message)

    def project_changed(self) -> None:
        """Invalidate the displayed project when the selected project changes."""
        self.query_one("#project-context", Static).update(
            "Project changed; refresh the Project tab."
        )

    def _input(self, selector: str) -> str:
        field = self.query_one(selector, Input)
        value = field.value.strip()
        if not value:
            raise ValueError(f"{field.placeholder} is required")
        return value

    async def refresh_project(self) -> bool:
        """Refresh the project list and report whether its RTOS context is active."""
        project, saved = self._project(), self._saved_project()
        self.query_one("#project-context", Static).update(
            (
                f"RTOS project: {project.rtos} · {project.local_root}"
                if project is not None
                else (
                    f"Historical RTOS project: {saved.snapshot['rtos']} · "
                    f"{saved.snapshot['local_root']}\n"
                    "Reload to activate the RTOS project and revalidate source access."
                    if saved is not None
                    else "No RTOS project loaded."
                )
            )
            + (f"\nProject: {saved.name}" if saved is not None else "")
        )
        if project is not None:
            for field_selector, value in (
                ("#project-managed-name", project.description.name),
                ("#project-managed-version", project.description.version),
            ):
                field = self.query_one(field_selector, Input)
                if not field.value and value:
                    field.value = value
        try:
            data: object = json.loads(await self._manage(["--list"]))
            if not isinstance(data, list) or not all(isinstance(item, str) for item in data):
                raise ValueError("invalid project list")
            with self.prevent(Select.Changed):
                project_selector = self.query_one("#project-saved", Select)
                selected = project_selector.value
                project_selector.set_options([(name, name) for name in data])
                project_selector.value = (
                    selected
                    if isinstance(selected, str) and selected in data
                    else saved.name if saved is not None and saved.name in data else Select.NULL
                )
        except (OSError, ValueError, StoreError, sqlite3.Error) as error:
            self._status(f"Error listing projects: {error}")
            return False
        return True

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        """Execute explicit project actions through the dashboard command pipeline."""
        action = event.button.id
        if action not in {"project-saved-refresh", "project-saved-load", "project-managed-create"}:
            return
        event.stop()
        if self._busy:
            self._status("Wait for the current project operation.")
            return
        self._busy = True
        try:
            if action == "project-saved-refresh":
                if await self.refresh_project():
                    self._status("Select a saved project.")
            elif action == "project-saved-load":
                selected = self.query_one("#project-saved", Select).value
                if not isinstance(selected, str):
                    raise ValueError("select a saved project")
                await self._manage(["--reload", selected])
                if await self.refresh_project():
                    self._status("Project reloaded; target firmware identity remains unverified.")
            else:
                await self._create()
        except (
            AnalysisError,
            OSError,
            ValueError,
            StoreError,
            sqlite3.Error,
            RpcError,
            ConnectionError,
            TimeoutError,
        ) as error:
            self._status(f"Error: {error}")
        finally:
            self._busy = False

    async def _create(self) -> None:
        project = self._project()
        if project is None:
            raise ValueError("load an RTOS project first")
        name = self._input("#project-managed-name")
        version = self._input("#project-managed-version")
        policy = self.query_one("#project-initial-policy", Select).value
        if policy not in ("default", "compromised"):
            raise ValueError("select an initial policy")
        await self._manage(["--create", name, version])
        saved, product = self._saved_project(), self._product_path()
        if saved is None or saved.name != name or product is None or self._project() is not project:
            raise ValueError("project changed after creation; create the initial policy via prompt")
        args = [
            "threat",
            "create",
            "initial",
            "Initial threat model",
            project.rtos,
            project.local_root,
        ]
        if policy == "compromised":
            args.append("--compromised-applications")
        try:
            await self._command(args, product)
        except (AnalysisError, OSError, ValueError, StoreError, sqlite3.Error, RpcError) as error:
            raise ValueError(
                f"project {name} was created, but its initial policy failed: {error}; "
                "create it via the prompt"
            ) from error
        if self._saved_project() is not saved or self._product_path() != product:
            raise ValueError(
                f"project {name} and model initial were created, but the project changed; "
                "select the model via the prompt"
            )
        try:
            await self._manage(["--select-threat-model", "initial"])
        except (OSError, ValueError, StoreError, sqlite3.Error, RpcError) as error:
            raise ValueError(
                f"project {name} and model initial were created, but selection failed: {error}; "
                "select it via the prompt"
            ) from error
        if await self.refresh_project():
            self._status("Project and initial model selected. Assumptions are not verified facts.")
