# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Dashboard tabs for local firmware-analysis evidence."""

import asyncio
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path
import re
import sqlite3

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import (
    Button,
    Checkbox,
    Collapsible,
    Input,
    RichLog,
    Select,
    Static,
    TabbedContent,
    TabPane,
)

from silicore_analysis import FunctionHardwareAssessment

from .analysis import AnalysisError
from .audit import ProjectContext
from .display import format_structure, parse_structured_text
from .firmware import FirmwareImage, FirmwareWorkspace
from .llm.approval_panel import ApprovalPanel
from .llm.context import RpcRequester, fetch_target_context
from .llm.contracts import JsonObject
from .llm.firmware_evidence import validate_svd_snapshot
from .llm.store import (
    ContextStore,
    EntryKind,
    FirmwareConclusion,
    HistoryEntry,
    ReverseSymbol,
    StoreError,
)
from .reverse import (
    ReverseSnapshot,
    TargetSvd,
    approve_proposal,
    export_annotations,
    load_reverse_snapshot,
    read_annotations,
    remove_annotation,
    verify_reverse_snapshot,
)
from .rpc import RpcError
from .project_firmware import current_project_firmware_link
from .project_screen import ProductCommand, ProjectCommand, ProjectPanel
from .projects import SavedProject

_EVIDENCE_PAGE_SIZE = 100
_JOURNAL_PAGE_SIZE = 20


class ReversePanel(Vertical):
    """Display command output and firmware review tabs in the dashboard."""

    DEFAULT_CSS = """
    ReversePanel { height: 1fr; }
    ReversePanel #central-tabs { height: 1fr; }
    ReversePanel TabPane { height: 1fr; overflow-y: auto; }
    ReversePanel RichLog { height: 1fr; min-height: 5; }
    ReversePanel Input, ReversePanel Select { width: 1fr; }
    ReversePanel .reverse-row { height: 3; }
    ReversePanel .reverse-count { height: 1; }
    ReversePanel #reverse-status { height: auto; min-height: 1; max-height: 3; }
    ReversePanel #reverse-link-context { height: 1; display: none; overflow: hidden; }
    ReversePanel #reverse-settings { height: auto; }
    ReversePanel #reverse-symbol-editor { height: auto; }
    """

    def __init__(
        self,
        workspace: FirmwareWorkspace,
        skills_directory: Path | None,
        client: RpcRequester | None = None,
        journal: Callable[[], ContextStore] | None = None,
        journal_persistent: bool = False,
        *,
        project_command: ProductCommand,
        project_context: Callable[[], ProjectContext | None],
        product_path: Callable[[], Path | None],
        project_manage: ProjectCommand,
        saved_project: Callable[[], SavedProject | None],
        project_changing: Callable[[], bool],
    ) -> None:
        super().__init__()
        self._workspace = workspace
        self._skills_directory = skills_directory
        self._client = client
        self._journal = journal
        self._journal_persistent = journal_persistent
        self._project_command = project_command
        self._project_context = project_context
        self._product_path = product_path
        self._project_manage = project_manage
        self._saved_project = saved_project
        self._project_changing = project_changing
        self._busy = False
        self._journal_cursors = [0]
        self._journal_entries: tuple[HistoryEntry, ...] = ()
        self._symbols: dict[str, ReverseSymbol] = {}
        self._conclusions: tuple[FirmwareConclusion, ...] = ()
        self._images: tuple[FirmwareImage, ...] = ()
        self._image: FirmwareImage | None = None
        self._snapshot: ReverseSnapshot | None = None
        self._project_link: tuple[SavedProject, JsonObject] | None = None
        self._image_generation = 0
        self._proposals: list[tuple[FunctionHardwareAssessment, int]] = []
        self._evidence: list[tuple[str, str]] = []
        self._evidence_page = 0

    def compose(self) -> ComposeResult:
        """Create central output and review tabs with explicit annotation actions."""
        with TabbedContent(id="central-tabs"):
            with TabPane("Output", id="central-output"):
                yield ApprovalPanel()
                yield Static("", id="agent-activity", markup=False)
                yield RichLog(id="command-output", wrap=True, markup=False, highlight=False)
            with TabPane("Firmware", id="reverse-tab-image"):
                with Collapsible(title="Image and sources", id="reverse-settings", collapsed=False):
                    yield Select[str]([], prompt="Select an image", id="reverse-image")
                    yield Input(
                        value="ghidra", placeholder="Analysis provider", id="reverse-provider"
                    )
                    yield Input(placeholder="Local SVD path (optional)", id="reverse-svd")
                    yield Checkbox("Use connected target SVD", id="reverse-target-svd")
                    yield Input(
                        value=str(self._skills_directory) if self._skills_directory else "",
                        placeholder="Skills directory (optional)",
                        id="reverse-skills",
                    )
                    yield Checkbox("Include indirect references", id="reverse-indirect")
                    with Horizontal(classes="reverse-row"):
                        yield Button("Refresh", id="reverse-refresh")
                        yield Button("Load", id="reverse-load", variant="primary")
                yield RichLog(
                    id="reverse-image-view", wrap=True, markup=False, min_width=1, auto_scroll=False
                )
            with TabPane("Symbols", id="reverse-tab-symbols"):
                yield Input(
                    placeholder="Filter function name or address", id="reverse-function-filter"
                )
                yield Select[int]([], prompt="Select a function", id="reverse-function")
                yield Static("", id="reverse-function-count", classes="reverse-count")
                with Collapsible(
                    title="Edit local symbol", id="reverse-symbol-editor", collapsed=True
                ):
                    yield Static("", id="reverse-symbol-current")
                    with Horizontal(classes="reverse-row"):
                        yield Input(placeholder="Local name", id="reverse-symbol-name")
                        yield Input(
                            placeholder="Note / source (optional)", id="reverse-symbol-note"
                        )
                    yield Button("Save local name", id="reverse-symbol-save")
                yield Button("Show evidence", id="reverse-function-evidence")
                yield RichLog(
                    id="reverse-functions-view",
                    wrap=True,
                    markup=False,
                    min_width=1,
                    auto_scroll=False,
                )
            with TabPane("Devices", id="reverse-tab-peripherals"):
                yield RichLog(
                    id="reverse-peripherals-view",
                    wrap=True,
                    markup=False,
                    min_width=1,
                    auto_scroll=False,
                )
            with TabPane("Registers", id="reverse-tab-registers"):
                yield RichLog(
                    id="reverse-registers-view",
                    wrap=True,
                    markup=False,
                    min_width=1,
                    auto_scroll=False,
                )
            with TabPane("Evidence", id="reverse-tab-evidence"):
                yield Input(
                    placeholder="Filter function, address, peripheral or register",
                    id="reverse-evidence-filter",
                )
                with Horizontal(classes="reverse-row"):
                    yield Button("Previous", id="reverse-evidence-previous")
                    yield Button("Next", id="reverse-evidence-next")
                yield Static("", id="reverse-evidence-count", classes="reverse-count")
                yield RichLog(
                    id="reverse-evidence-view",
                    wrap=True,
                    markup=False,
                    min_width=1,
                    auto_scroll=False,
                )
            with TabPane("Proposals", id="reverse-tab-proposals"):
                yield Select[int]([], prompt="Select a proposal", id="reverse-proposal")
                with Horizontal(classes="reverse-row"):
                    yield Button("Approve", id="reverse-approve", variant="warning")
                    yield Button("Remove", id="reverse-remove")
                yield RichLog(
                    id="reverse-proposals-view",
                    wrap=True,
                    markup=False,
                    min_width=1,
                    auto_scroll=False,
                )
            with TabPane("Approved", id="reverse-tab-approved"):
                yield Input(placeholder="Export path (new file)", id="reverse-export-path")
                yield Button("Export approved", id="reverse-export")
                yield RichLog(
                    id="reverse-approved-view",
                    wrap=True,
                    markup=False,
                    min_width=1,
                    auto_scroll=False,
                )
            with TabPane("Agent", id="reverse-tab-agent"):
                yield Static(
                    "Session-level observations may concern multiple images; verify provenance.",
                    classes="reverse-count",
                )
                yield Select[str]([], prompt="Select an agent session", id="reverse-agent-session")
                with Horizontal(classes="reverse-row"):
                    yield Button("Refresh", id="reverse-agent-refresh")
                    yield Button("Previous", id="reverse-agent-previous")
                    yield Button("Next", id="reverse-agent-next")
                yield Static("", id="reverse-agent-count", classes="reverse-count")
                yield RichLog(
                    id="reverse-agent-view", wrap=True, markup=False, min_width=1, auto_scroll=False
                )
            with TabPane("Project", id="project-tab"):
                yield ProjectPanel(
                    self._project_command,
                    self._project_context,
                    self._product_path,
                    self._project_manage,
                    self._saved_project,
                )
        yield Static("", id="reverse-link-context", markup=False)
        yield Static("Select an image in Firmware.", id="reverse-status", markup=False)

    async def on_mount(self) -> None:
        """List local images without requiring a target."""
        await self._refresh_images()

    @property
    def busy(self) -> bool:
        """Return whether a local review operation is running."""
        return self._busy

    @property
    def has_linked_review(self) -> bool:
        """Return whether the current review retains project-link provenance."""
        return self._project_link is not None

    async def project_changed(self) -> None:
        """Discard UI selections from the previous project and reload its workspace."""
        self._image_generation += 1
        self._clear_review()
        self.query_one(ProjectPanel).project_changed()
        self._journal_persistent = True
        await self._refresh_images()

    def _status(self, message: str) -> None:
        self.query_one("#reverse-status", Static).update(message)

    async def _refresh_images(self) -> bool:
        selector = self.query_one("#reverse-image", Select)
        selected = selector.value
        generation = self._image_generation
        try:
            if self._project_link is not None:
                images, failures = await asyncio.to_thread(self._workspace.inspect_images)
            else:
                images = await asyncio.to_thread(self._workspace.list_images)
                failures = {}
        except (OSError, ValueError) as error:
            if generation == self._image_generation:
                self._status(f"Cannot list images: {error}")
            return False
        if generation != self._image_generation:
            return False
        self._images = images
        selector.set_options([(item.image_id, item.image_id) for item in images])
        if any(item.image_id == selected for item in images):
            selector.value = selected
        elif self._snapshot is not None:
            self._clear_review()
        if failures:
            self._status(
                f"{len(images)} image(s); {len(failures)} unavailable (see Project inventory)"
            )
        elif self._project_link is not None:
            self._status(f"{len(images)} image(s)")
        else:
            self._status(f"{len(images)} image(s) in {self._workspace.root}")
        return True

    async def refresh_images(
        self, image_id: str | None = None, analysis_ready: bool = False
    ) -> None:
        """Refresh images and select a newly acquired image if none is selected."""
        if self._busy or not await self._refresh_images():
            return
        selector = self.query_one("#reverse-image", Select)
        if (
            image_id is not None
            and selector.value is Select.NULL
            and any(image.image_id == image_id for image in self._images)
        ):
            selector.value = image_id
        if analysis_ready and image_id is not None and selector.value == image_id:
            if self._snapshot is not None:
                self._status("Analysis updated; reload the review to use the new result.")
            else:
                try:
                    await self._load()
                except (
                    OSError,
                    ValueError,
                    AnalysisError,
                    RpcError,
                    ConnectionError,
                    TimeoutError,
                    StoreError,
                    sqlite3.Error,
                ) as error:
                    self._status(f"Cannot load completed analysis: {error}")

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle explicit local review actions."""
        if event.button.id not in {
            "reverse-refresh",
            "reverse-load",
            "reverse-approve",
            "reverse-remove",
            "reverse-export",
            "reverse-function-evidence",
            "reverse-evidence-previous",
            "reverse-evidence-next",
            "reverse-agent-refresh",
            "reverse-agent-previous",
            "reverse-agent-next",
            "reverse-symbol-save",
        }:
            return
        event.stop()
        if self._project_changing() or self._busy:
            self._status("Wait for the current project or review operation.")
            return
        self._busy = True
        try:
            if event.button.id == "reverse-refresh":
                await self._refresh_images()
            elif event.button.id == "reverse-load":
                await self._load()
            elif event.button.id == "reverse-approve":
                await self._approve()
            elif event.button.id == "reverse-remove":
                await self._remove()
            elif event.button.id == "reverse-export":
                await self._export()
            elif event.button.id == "reverse-function-evidence":
                self._show_function_evidence()
            elif event.button.id == "reverse-evidence-previous":
                self._evidence_page -= 1
                self._render_evidence()
            elif event.button.id == "reverse-evidence-next":
                self._evidence_page += 1
                self._render_evidence()
            elif event.button.id == "reverse-agent-refresh":
                self._refresh_journal()
            elif event.button.id == "reverse-agent-previous":
                if len(self._journal_cursors) > 1:
                    self._journal_cursors.pop()
                self._render_journal()
            elif event.button.id == "reverse-agent-next":
                self._journal_next()
            elif event.button.id == "reverse-symbol-save":
                await self._save_symbol()
        except (
            OSError,
            ValueError,
            AnalysisError,
            RpcError,
            ConnectionError,
            TimeoutError,
            StoreError,
            sqlite3.Error,
        ) as error:
            self._status(f"Error: {error}")
        finally:
            self._busy = False

    async def _target_svd(self) -> TargetSvd:
        if self._client is None:
            raise ValueError("target SVD requires a server connection")
        context = await fetch_target_context(self._client)
        response = await self._client.request("svd.correlation_snapshot", {"timeout": 60.0})
        if await fetch_target_context(self._client) != context:
            raise ValueError("target context changed during SVD capture; retry")
        device, digest = validate_svd_snapshot(response)
        return TargetSvd(device, digest, context.context_id)

    async def _current_target_svd(self, snapshot: ReverseSnapshot) -> TargetSvd | None:
        return await self._target_svd() if snapshot.target_context_id is not None else None

    async def _load(self) -> None:
        self._clear_review()
        selected = self.query_one("#reverse-image", Select).value
        image = next((item for item in self._images if item.image_id == selected), None)
        if image is None:
            raise ValueError("select an image")
        self._image = image
        provider = self.query_one("#reverse-provider", Input).value.strip()
        if re.fullmatch(r"[a-z][a-z0-9-]*", provider) is None:
            raise ValueError("invalid analysis provider identifier")
        svd = self.query_one("#reverse-svd", Input).value.strip()
        skills = self.query_one("#reverse-skills", Input).value.strip()
        include_indirect = self.query_one("#reverse-indirect", Checkbox).value
        use_target_svd = self.query_one("#reverse-target-svd", Checkbox).value
        if use_target_svd and svd:
            raise ValueError("choose either a local SVD or the target SVD")
        try:
            await asyncio.to_thread((image.directory / "analysis" / f"{provider}-v1.json").stat)
        except FileNotFoundError:
            self._write("#reverse-image-view", format_structure(image.manifest))
            self._refresh_journal()
            self._status(f"Loaded {image.image_id}; no analysis yet. Run firmware analyze first.")
            return
        target_svd = await self._target_svd() if use_target_svd else None
        snapshot = await asyncio.to_thread(
            load_reverse_snapshot,
            image,
            provider,
            Path(svd) if svd else None,
            Path(skills) if skills else None,
            include_indirect,
            target_svd,
        )
        annotations = await asyncio.to_thread(read_annotations, snapshot)
        self._snapshot = snapshot
        self._refresh_symbols()
        self._refresh_conclusions()
        self._render_review(snapshot, annotations)
        self._refresh_journal()
        self.query_one("#reverse-settings", Collapsible).collapsed = True
        self._status(
            f"Loaded {image.image_id}; {len(snapshot.analysis.functions)} function(s). "
            "Static evidence does not establish runtime execution."
            + (
                " Analysis limitations are listed in Firmware."
                if snapshot.analysis.limitations
                else ""
            )
        )

    async def open_project_firmware(
        self, saved: SavedProject, link_id: int, function_address: int | None = None
    ) -> JsonObject:
        """Open an explicitly linked static analysis without contacting the target.

        Parameters
        ----------
        saved : SavedProject
            Currently selected project.
        link_id : int
            Association whose inputs and provider result must be current.
        function_address : int or None
            Optional exact function start address.

        Returns
        -------
        JsonObject
            Verified association and selected project identity.

        Raises
        ------
        ValueError
            If the selection, project, or analysis is invalid or changes during loading.
        """
        if self._busy or self._project_changing():
            raise ValueError("wait for the current project or review operation")
        self._busy = True
        self._image_generation += 1
        try:
            if self._saved_project() is not saved or self._workspace.root != saved.firmware:
                raise ValueError("project changed; reload the association")
            link = await asyncio.to_thread(
                current_project_firmware_link, saved, link_id, require_analysis=True
            )
            image_id, provider = link.get("image_id"), link.get("provider")
            if not isinstance(image_id, str) or not isinstance(provider, str):
                raise ValueError("invalid project firmware link identity")
            images, failures = await asyncio.to_thread(self._workspace.inspect_images)
            image = next((item for item in images if item.image_id == image_id), None)
            if image is None:
                raise ValueError(
                    f"project firmware image is unavailable: {failures.get(image_id, 'missing')}"
                )
            snapshot = await asyncio.to_thread(load_reverse_snapshot, image, provider, None, None)
            if (
                snapshot.analysis.image_id != image_id
                or snapshot.analysis.provider != provider
                or snapshot.analysis.sha256 != link.get("artifact_sha256")
                or snapshot.result_sha256 != link.get("analysis_sha256")
            ):
                raise ValueError("project firmware analysis changed; reload the association")
            if (
                function_address is not None
                and sum(
                    function.start == function_address for function in snapshot.analysis.functions
                )
                != 1
            ):
                raise ValueError("function address is absent or ambiguous in the linked analysis")
            annotations = await asyncio.to_thread(read_annotations, snapshot)
            current = await asyncio.to_thread(
                current_project_firmware_link, saved, link_id, require_analysis=True
            )
            if self._saved_project() is not saved or self._project_changing() or current != link:
                raise ValueError("project or firmware association changed during review loading")
            self._clear_review()
            try:
                self._images = images
                selector = self.query_one("#reverse-image", Select)
                with self.prevent(Select.Changed):
                    selector.set_options([(item.image_id, item.image_id) for item in images])
                    selector.value = image_id
                self.query_one("#reverse-provider", Input).value = provider
                self.query_one("#reverse-svd", Input).value = ""
                self.query_one("#reverse-target-svd", Checkbox).value = False
                self.query_one("#reverse-indirect", Checkbox).value = False
                self.query_one("#reverse-function-filter", Input).value = ""
                self._image = image
                self._snapshot = snapshot
                self._project_link = (saved, link)
                self._refresh_symbols()
                self._refresh_conclusions()
                self._render_review(snapshot, annotations)
                self._write(
                    "#reverse-image-view",
                    "Project association verified on opening:\n"
                    + format_structure({"project": saved.name, **link}),
                )
                if function_address is not None:
                    self.query_one("#reverse-function", Select).value = function_address
                    self._render_function()
                self._refresh_journal()
                self.query_one("#reverse-settings", Collapsible).collapsed = True
                self.query_one("#reverse-link-context", Static).update(
                    f"Snapshot may be stale · Project {saved.name} · association #{link_id} · "
                    f"{link['kind']}/{link['component']} (details in Firmware)"
                )
                self.query_one("#reverse-link-context", Static).display = True
                self._status(
                    "Linked static analysis loaded without SVD or target access."
                    + (
                        " Analysis limitations are listed in Firmware."
                        if snapshot.analysis.limitations
                        else ""
                    )
                )
                self.query_one("#central-tabs", TabbedContent).active = "reverse-tab-symbols"
            except (OSError, ValueError, StoreError, sqlite3.Error):
                self._clear_review()
                raise
            return {"project": saved.name, **link}
        finally:
            self._busy = False

    async def _verify_project_link(self) -> None:
        if self._project_link is None:
            return
        saved, link = self._project_link
        link_id = link.get("id")
        if self._saved_project() is not saved or type(link_id) is not int:
            raise ValueError("project changed; reload the linked review")
        assert isinstance(link_id, int)
        current = await asyncio.to_thread(
            current_project_firmware_link, saved, link_id, require_analysis=True
        )
        if self._saved_project() is not saved or current != link:
            raise ValueError("project firmware association changed; reload the linked review")

    def _write(self, selector: str, text: str) -> None:
        self.query_one(selector, RichLog).write(Text(text))

    def _clear_review(self) -> None:
        self._image = None
        self._snapshot = None
        self._project_link = None
        self.query_one("#reverse-link-context", Static).update("")
        self.query_one("#reverse-link-context", Static).display = False
        self._symbols.clear()
        self._conclusions = ()
        self._proposals.clear()
        self._evidence.clear()
        self._evidence_page = 0
        self.query_one("#reverse-proposal", Select).set_options([])
        self.query_one("#reverse-function", Select).set_options([])
        self.query_one("#reverse-function-count", Static).update("")
        self.query_one("#reverse-evidence-count", Static).update("")
        self.query_one("#reverse-agent-session", Select).set_options([])
        self.query_one("#reverse-agent-count", Static).update("")
        self._journal_cursors = [0]
        self._journal_entries = ()
        self.query_one("#reverse-agent-view", RichLog).clear()
        self._clear_views()

    def _clear_views(self) -> None:
        for view in (
            "image",
            "functions",
            "peripherals",
            "registers",
            "evidence",
            "proposals",
            "approved",
        ):
            self.query_one(f"#reverse-{view}-view", RichLog).clear()

    def _render_review(self, snapshot: ReverseSnapshot, annotations: JsonObject) -> None:
        self._clear_views()
        self._write("#reverse-image-view", format_structure(snapshot.image.manifest))
        if snapshot.analysis.limitations:
            self._write(
                "#reverse-image-view",
                "Analysis limitations:\n" + "\n".join(snapshot.analysis.limitations),
            )
        self._update_functions()
        self._evidence = []
        self._evidence_page = 0
        profile = snapshot.profile
        if profile is None:
            for view in ("peripherals", "registers", "proposals"):
                self._write(
                    f"#reverse-{view}-view", "Load a local or target SVD to correlate evidence."
                )
        else:
            for function_profile in profile.functions:
                for access in function_profile.accesses:
                    self._write(
                        "#reverse-registers-view",
                        f"{access.peripheral_name}.{access.register_name} @ 0x{access.address:x} "
                        f"{access.operation} function=0x{function_profile.function_start:x}",
                    )
                    text = format_structure(
                        {
                            "function": function_profile.function_name,
                            "function_address": f"0x{function_profile.function_start:x}",
                            **asdict(access),
                        }
                    )
                    search = f"{text} 0x{access.address:x} 0x{access.instruction_address:x}"
                    self._evidence.append((search.casefold(), text))
            for item in profile.unmatched_references:
                text = f"Unmatched:\n{format_structure(asdict(item), indent='  ')}"
                search = f"{text} 0x{item.address:x} 0x{item.function_start:x}".casefold()
                self._evidence.append((search, text))
        self._render_peripherals()
        self._render_evidence()
        self._proposals = [
            (assessment, index)
            for assessment in snapshot.assessments
            for index in range(len(assessment.proposals))
        ]
        selector = self.query_one("#reverse-proposal", Select)
        selector.set_options(
            [
                (
                    f"0x{assessment.function_start:x} {assessment.proposals[index].suggested_name}",
                    option,
                )
                for option, (assessment, index) in enumerate(self._proposals)
            ]
        )
        for assessment in snapshot.assessments:
            self._write(
                "#reverse-proposals-view",
                format_structure(asdict(assessment)),
            )
        if not self._proposals:
            self._write("#reverse-proposals-view", "No proposals; no matching enabled rules.")
        self._write("#reverse-approved-view", format_structure(annotations))

    def _refresh_conclusions(self) -> None:
        snapshot = self._snapshot
        self._conclusions = (
            self._journal().firmware_conclusions(snapshot.image.image_id, snapshot.result_sha256)
            if self._journal is not None and snapshot is not None
            else ()
        )

    def refresh_conclusions(self, image_id: str) -> None:
        """Refresh model interpretations without changing the selected review or editor."""
        snapshot = self._snapshot
        if snapshot is None or snapshot.image.image_id != image_id:
            return
        try:
            self._refresh_conclusions()
            self._render_function(sync_editor=False)
            self._render_peripherals()
        except (StoreError, sqlite3.Error, ValueError) as error:
            self._status(f"Cannot refresh agent conclusions: {error}")

    def _conclusion_text(self, conclusion: FirmwareConclusion, latest: bool) -> str:
        snapshot = self._snapshot
        compatible = (
            not conclusion.svd_sha256
            or snapshot is not None
            and conclusion.svd_sha256 == snapshot.svd_model_sha256
        )
        state = "loaded snapshot" if compatible else "different or unloaded SVD; historical only"
        suggested = (
            f"\nSuggested name (unapproved): {conclusion.suggested_name}"
            if conclusion.suggested_name
            else ""
        )
        return (
            f"LLM interpretation {'[latest]' if latest else '[history]'} "
            f"[{state}] confidence={conclusion.confidence}\n"
            f"{conclusion.summary}\nEvidence: {conclusion.evidence}{suggested}\n"
            f"{conclusion.created_at} provider={conclusion.provider_id} "
            f"session={conclusion.session_id} context={conclusion.context_id} "
            f"analysis={conclusion.analysis_sha256} "
            f"svd={conclusion.svd_sha256 or '(not used)'}"
        )

    def _render_peripherals(self) -> None:
        view = self.query_one("#reverse-peripherals-view", RichLog)
        view.clear()
        snapshot = self._snapshot
        if snapshot is None:
            return
        if snapshot.profile is None:
            view.write("Load a local or target SVD to correlate evidence.")
        else:
            for function in snapshot.profile.functions:
                for activity in function.peripheral_activity:
                    view.write(
                        Text(
                            f"{activity.peripheral_name}  function=0x{function.function_start:x} "
                            f"reads={activity.read_count} writes={activity.write_count} "
                            f"read/write={activity.read_write_count} unknown={activity.unknown_count}"
                        )
                    )
        seen: set[str] = set()
        for conclusion in self._conclusions:
            if conclusion.entity_kind == "peripheral":
                view.write(
                    Text(
                        f"\nPeripheral: {conclusion.entity_id}\n"
                        + self._conclusion_text(conclusion, conclusion.entity_id not in seen)
                    )
                )
                seen.add(conclusion.entity_id)
        if not seen:
            view.write(
                "No structured LLM peripheral conclusions recorded for this analysis; "
                "free-text conversation is not automatically attributed."
            )

    def _refresh_journal(self) -> None:
        selector = self.query_one("#reverse-agent-session", Select)
        selected = selector.value
        image = self._image
        if self._journal is None or image is None:
            selector.set_options([])
            self._journal_cursors = [0]
            self._render_journal()
            return
        sessions = self._journal().firmware_sessions(image.image_id)
        with self.prevent(Select.Changed):
            selector.set_options(
                [
                    (
                        f"{session.created_at} {session.provider_id} {session.session_id}",
                        session.session_id,
                    )
                    for session in sessions
                ]
            )
            selector.value = (
                selected
                if any(session.session_id == selected for session in sessions)
                else sessions[-1].session_id if sessions else Select.NULL
            )
        self._journal_cursors = [0]
        self._render_journal()

    def _refresh_symbols(self) -> None:
        snapshot = self._snapshot
        if self._journal is None or snapshot is None:
            self._symbols = {}
            return
        symbols = self._journal().reverse_symbols(
            snapshot.image.image_id,
            snapshot.result_sha256,
            snapshot.svd_sha256 or "",
            snapshot.indirect_sha256 or "",
        )
        names = {f"0x{function.start:x}": function.name for function in snapshot.analysis.functions}
        if any(names.get(symbol.address) != symbol.original_name for symbol in symbols):
            raise ValueError("saved symbol original name does not match the analysis")
        self._symbols = {symbol.address: symbol for symbol in symbols}

    async def _save_symbol(self) -> None:
        snapshot = self._snapshot
        selected = self.query_one("#reverse-function", Select).value
        if snapshot is None or not isinstance(selected, int):
            raise ValueError("load analysis and select a function")
        if self._journal is None:
            raise ValueError("local names require an enabled agent journal")
        function = next(
            (item for item in snapshot.analysis.functions if item.start == selected), None
        )
        if function is None:
            raise ValueError("selected function is not part of this analysis")
        label = self.query_one("#reverse-symbol-name", Input).value.strip()
        note = self.query_one("#reverse-symbol-note", Input).value.strip()
        await self._verify_project_link()
        target_svd = await self._current_target_svd(snapshot)
        await asyncio.to_thread(verify_reverse_snapshot, snapshot, target_svd)
        self._journal().save_reverse_symbol(
            snapshot.image.image_id,
            snapshot.result_sha256,
            snapshot.svd_sha256 or "",
            snapshot.indirect_sha256 or "",
            f"0x{function.start:x}",
            function.name,
            label,
            note,
        )
        self._refresh_symbols()
        self._update_functions()
        suffix = "" if self._journal_persistent else " Memory only; configure --llm-store."
        self._status(f"Local name saved; Ghidra was not modified.{suffix}")

    def _render_journal(self) -> None:
        view = self.query_one("#reverse-agent-view", RichLog)
        view.clear()
        selected = self.query_one("#reverse-agent-session", Select).value
        self._journal_entries = ()
        if self._journal is None:
            view.write("Agent unavailable; no conversation journal.")
        elif not isinstance(selected, str):
            view.write("No agent conversation linked to this image.")
        else:
            entries = self._journal().history(
                selected, self._journal_cursors[-1], _JOURNAL_PAGE_SIZE + 1
            )
            self._journal_entries = entries
            for entry in entries[:_JOURNAL_PAGE_SIZE]:
                payload: dict[str, object] = dict(entry.payload)
                content = payload.get("content")
                if entry.kind == EntryKind.TOOL_RESULT and isinstance(content, str):
                    payload["content"] = parse_structured_text(content)
                view.write(
                    Text(
                        f"#{entry.sequence} {entry.created_at} {entry.kind.value} "
                        f"context={entry.context_id}\n" + format_structure(payload)
                    )
                )
        self.query_one("#reverse-agent-previous", Button).disabled = len(self._journal_cursors) == 1
        self.query_one("#reverse-agent-next", Button).disabled = (
            len(self._journal_entries) <= _JOURNAL_PAGE_SIZE
        )
        persistence = "persistent" if self._journal_persistent else "memory only; use --llm-store"
        self.query_one("#reverse-agent-count", Static).update(
            f"Page {len(self._journal_cursors)} · {persistence}"
        )

    def _journal_next(self) -> None:
        if len(self._journal_entries) > _JOURNAL_PAGE_SIZE:
            self._journal_cursors.append(self._journal_entries[_JOURNAL_PAGE_SIZE - 1].sequence)
            self._render_journal()

    def on_input_changed(self, event: Input.Changed) -> None:
        """Filter functions or evidence without changing the saved analysis."""
        if event.input.id == "reverse-function-filter":
            self._update_functions()
        elif event.input.id == "reverse-evidence-filter":
            self._evidence_page = 0
            self._render_evidence()

    def on_select_changed(self, event: Select.Changed) -> None:
        """Display details for the selected function."""
        if event.select.id == "reverse-function":
            self._render_function()
        elif event.select.id == "reverse-agent-session":
            self._journal_cursors = [0]
            try:
                self._render_journal()
            except (StoreError, sqlite3.Error, ValueError, KeyError) as error:
                self._status(f"Cannot read agent journal: {error}")

    def _update_functions(self) -> None:
        selector = self.query_one("#reverse-function", Select)
        selected = selector.value
        query = self.query_one("#reverse-function-filter", Input).value.strip().casefold()
        functions = () if self._snapshot is None else self._snapshot.analysis.functions
        matches = []
        options = []
        for function in functions:
            address = f"0x{function.start:x}"
            symbol = self._symbols.get(address)
            label = f"{address} {function.name}"
            if symbol is not None:
                label += f" → {symbol.label}"
            if query in label.casefold():
                matches.append(function)
                options.append((label, function.start))
        with self.prevent(Select.Changed):
            selector.set_options(options)
            selector.value = (
                selected
                if any(function.start == selected for function in matches)
                else matches[0].start if matches else Select.NULL
            )
        self.query_one("#reverse-function-count", Static).update(
            f"{len(matches)} / {len(functions)} functions"
        )
        self._render_function()

    def _render_function(self, *, sync_editor: bool = True) -> None:
        view = self.query_one("#reverse-functions-view", RichLog)
        view.clear()
        snapshot = self._snapshot
        selected = self.query_one("#reverse-function", Select).value
        function = (
            next((item for item in snapshot.analysis.functions if item.start == selected), None)
            if snapshot is not None
            else None
        )
        if function is None:
            self.query_one("#reverse-symbol-current", Static).update("Select a function above.")
            if sync_editor:
                self.query_one("#reverse-symbol-name", Input).value = ""
                self.query_one("#reverse-symbol-note", Input).value = ""
            view.write("Select a matching function.")
            return
        symbol = self._symbols.get(f"0x{function.start:x}")
        if sync_editor:
            self.query_one("#reverse-symbol-name", Input).value = symbol.label if symbol else ""
            self.query_one("#reverse-symbol-note", Input).value = symbol.note if symbol else ""
        self.query_one("#reverse-symbol-current", Static).update(
            f"0x{function.start:x} {function.name}"
        )
        if symbol is not None:
            self._write(
                "#reverse-functions-view",
                f"Auditor name: {symbol.label}\nNote: {symbol.note}\nSaved: {symbol.updated_at}",
            )
        conclusions = [
            item
            for item in self._conclusions
            if item.entity_kind == "function" and item.entity_id == f"0x{function.start:x}"
        ]
        for index, conclusion in enumerate(conclusions):
            self._write("#reverse-functions-view", self._conclusion_text(conclusion, index == 0))
        if not conclusions:
            self._write(
                "#reverse-functions-view",
                "No structured LLM conclusion recorded for this function; "
                "free-text conversation is not automatically attributed.",
            )
        self._write(
            "#reverse-functions-view",
            f"0x{function.start:x}-0x{function.end:x}  {function.name}  "
            f"instructions={len(function.instructions)} calls={len(function.calls)}",
        )
        for instruction in function.instructions:
            self._write(
                "#reverse-functions-view",
                f"  0x{instruction.address:x} {instruction.encoded_bytes.hex()} "
                f"{instruction.mnemonic} {', '.join(instruction.operands)}",
            )
        for call in function.calls:
            self._write(
                "#reverse-functions-view",
                f"  call 0x{call.source:x} -> 0x{call.target:x} "
                f"{call.target_name or '(unnamed)'}",
            )
        for block in function.basic_blocks:
            self._write(
                "#reverse-functions-view",
                f"  block 0x{block.start:x}-0x{block.end:x} successors: "
                + ", ".join(f"0x{successor:x}" for successor in block.successors),
            )

    def _render_evidence(self) -> None:
        query = self.query_one("#reverse-evidence-filter", Input).value.strip().casefold()
        matches = [text for search, text in self._evidence if query in search]
        pages = max(1, (len(matches) + _EVIDENCE_PAGE_SIZE - 1) // _EVIDENCE_PAGE_SIZE)
        self._evidence_page = max(0, min(self._evidence_page, pages - 1))
        self.query_one("#reverse-evidence-previous", Button).disabled = self._evidence_page == 0
        self.query_one("#reverse-evidence-next", Button).disabled = self._evidence_page == pages - 1
        self.query_one("#reverse-evidence-count", Static).update(
            f"{len(matches)} entries · page {self._evidence_page + 1}/{pages}"
        )
        view = self.query_one("#reverse-evidence-view", RichLog)
        view.clear()
        if self._snapshot is None or self._snapshot.profile is None:
            view.write("Load a local or target SVD to correlate evidence.")
        elif not matches:
            view.write("No matching evidence.")
        start = self._evidence_page * _EVIDENCE_PAGE_SIZE
        for text in matches[start : start + _EVIDENCE_PAGE_SIZE]:
            view.write(Text(text))

    def _show_function_evidence(self) -> None:
        selected = self.query_one("#reverse-function", Select).value
        if self._snapshot is None or not isinstance(selected, int):
            raise ValueError("load analysis and select a function")
        self.query_one("#reverse-evidence-filter", Input).value = f"0x{selected:x}"
        self._evidence_page = 0
        self._render_evidence()
        tabs = self.query_one("#central-tabs", TabbedContent)
        tabs.query_one("ContentTabs").focus()
        tabs.active = "reverse-tab-evidence"

    async def _approve(self) -> None:
        snapshot = self._snapshot
        selected = self.query_one("#reverse-proposal", Select).value
        if (
            snapshot is None
            or not isinstance(selected, int)
            or not 0 <= selected < len(self._proposals)
        ):
            raise ValueError("load analysis and select a proposal")
        assessment, index = self._proposals[selected]
        await self._verify_project_link()
        target_svd = await self._current_target_svd(snapshot)
        document = await asyncio.to_thread(
            approve_proposal, snapshot, assessment, index, target_svd
        )
        self._render_review(snapshot, document)
        self._status("Proposal approved and saved locally. Ghidra was not modified.")

    async def _export(self) -> None:
        if self._snapshot is None:
            raise ValueError("load an analysis first")
        value = self.query_one("#reverse-export-path", Input).value.strip()
        if not value:
            raise ValueError("enter a new export filename")
        await self._verify_project_link()
        target_svd = await self._current_target_svd(self._snapshot)
        count = await asyncio.to_thread(export_annotations, self._snapshot, Path(value), target_svd)
        self._status(f"Exported {count} approved annotation(s) to {value}")

    async def _remove(self) -> None:
        snapshot = self._snapshot
        selected = self.query_one("#reverse-proposal", Select).value
        if (
            snapshot is None
            or not isinstance(selected, int)
            or not 0 <= selected < len(self._proposals)
        ):
            raise ValueError("load analysis and select a proposal")
        assessment, _ = self._proposals[selected]
        await self._verify_project_link()
        target_svd = await self._current_target_svd(snapshot)
        document = await asyncio.to_thread(
            remove_annotation, snapshot, assessment.function_start, target_svd
        )
        self._render_review(snapshot, document)
        self._status("Approval removed. Ghidra was not modified.")
