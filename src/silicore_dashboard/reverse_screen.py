# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Dashboard tabs for local firmware-analysis evidence."""

import asyncio
from dataclasses import asdict
import json
from pathlib import Path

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
from .firmware import FirmwareImage, FirmwareWorkspace
from .llm.contracts import JsonObject
from .reverse import (
    ReverseSnapshot,
    approve_proposal,
    export_annotations,
    load_reverse_snapshot,
    read_annotations,
    remove_annotation,
)

_EVIDENCE_PAGE_SIZE = 100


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
    ReversePanel #reverse-settings { height: auto; }
    """

    def __init__(self, workspace: FirmwareWorkspace, skills_directory: Path | None) -> None:
        super().__init__()
        self._workspace = workspace
        self._skills_directory = skills_directory
        self._images: tuple[FirmwareImage, ...] = ()
        self._snapshot: ReverseSnapshot | None = None
        self._proposals: list[tuple[FunctionHardwareAssessment, int]] = []
        self._evidence: list[tuple[str, str]] = []
        self._evidence_page = 0

    def compose(self) -> ComposeResult:
        """Create central output and review tabs with explicit annotation actions."""
        with TabbedContent(id="central-tabs"):
            with TabPane("Output", id="central-output"):
                yield RichLog(id="command-output", wrap=True, markup=False, highlight=False)
            with TabPane("Firmware", id="reverse-tab-image"):
                with Collapsible(title="Image and sources", id="reverse-settings", collapsed=False):
                    yield Select[str]([], prompt="Select an image", id="reverse-image")
                    yield Input(
                        value="ghidra", placeholder="Analysis provider", id="reverse-provider"
                    )
                    yield Input(placeholder="Local SVD path (optional)", id="reverse-svd")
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
            with TabPane("Functions", id="reverse-tab-functions"):
                yield Input(
                    placeholder="Filter function name or address", id="reverse-function-filter"
                )
                yield Select[int]([], prompt="Select a function", id="reverse-function")
                yield Static("", id="reverse-function-count", classes="reverse-count")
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
        yield Static("Select an image in Firmware.", id="reverse-status", markup=False)

    async def on_mount(self) -> None:
        """List local images without requiring a target."""
        await self._refresh_images()

    def _status(self, message: str) -> None:
        self.query_one("#reverse-status", Static).update(message)

    async def _refresh_images(self) -> None:
        self._clear_review()
        try:
            self._images = tuple(await asyncio.to_thread(self._workspace.list_images))
            selector = self.query_one("#reverse-image", Select)
            selector.set_options([(item.image_id, item.image_id) for item in self._images])
            self._status(f"{len(self._images)} image(s) in {self._workspace.root}")
        except (OSError, ValueError) as error:
            self._status(f"Cannot list images: {error}")

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle explicit local review actions."""
        event.stop()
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
        except (OSError, ValueError, AnalysisError) as error:
            self._status(f"Error: {error}")

    async def _load(self) -> None:
        self._clear_review()
        selected = self.query_one("#reverse-image", Select).value
        image = next((item for item in self._images if item.image_id == selected), None)
        if image is None:
            raise ValueError("select an image")
        provider = self.query_one("#reverse-provider", Input).value.strip()
        svd = self.query_one("#reverse-svd", Input).value.strip()
        skills = self.query_one("#reverse-skills", Input).value.strip()
        include_indirect = self.query_one("#reverse-indirect", Checkbox).value
        snapshot = await asyncio.to_thread(
            load_reverse_snapshot,
            image,
            provider,
            Path(svd) if svd else None,
            Path(skills) if skills else None,
            include_indirect,
        )
        annotations = await asyncio.to_thread(read_annotations, snapshot)
        self._snapshot = snapshot
        self._render_review(snapshot, annotations)
        self.query_one("#reverse-settings", Collapsible).collapsed = True
        self._status(
            f"Loaded {image.image_id}; {len(snapshot.analysis.functions)} function(s). "
            "Static evidence does not establish runtime execution."
        )

    def _write(self, selector: str, text: str) -> None:
        self.query_one(selector, RichLog).write(Text(text))

    def _clear_review(self) -> None:
        self._snapshot = None
        self._proposals.clear()
        self._evidence.clear()
        self._evidence_page = 0
        self.query_one("#reverse-proposal", Select).set_options([])
        self.query_one("#reverse-function", Select).set_options([])
        self.query_one("#reverse-function-count", Static).update("")
        self.query_one("#reverse-evidence-count", Static).update("")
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
        self._write("#reverse-image-view", json.dumps(snapshot.image.manifest, indent=2))
        self._update_functions()
        self._evidence = []
        self._evidence_page = 0
        profile = snapshot.profile
        if profile is None:
            for view in ("peripherals", "registers", "proposals"):
                self._write(f"#reverse-{view}-view", "Load a local SVD to correlate evidence.")
        else:
            for function_profile in profile.functions:
                for activity in function_profile.peripheral_activity:
                    self._write(
                        "#reverse-peripherals-view",
                        f"{activity.peripheral_name}  function=0x{function_profile.function_start:x} "
                        f"reads={activity.read_count} writes={activity.write_count} "
                        f"read/write={activity.read_write_count} unknown={activity.unknown_count}",
                    )
                for access in function_profile.accesses:
                    self._write(
                        "#reverse-registers-view",
                        f"{access.peripheral_name}.{access.register_name} @ 0x{access.address:x} "
                        f"{access.operation} function=0x{function_profile.function_start:x}",
                    )
                    text = json.dumps(
                        {
                            "function": function_profile.function_name,
                            "function_address": f"0x{function_profile.function_start:x}",
                            **asdict(access),
                        },
                        indent=2,
                    )
                    search = f"{text} 0x{access.address:x} 0x{access.instruction_address:x}"
                    self._evidence.append((search.casefold(), text))
            for item in profile.unmatched_references:
                text = f"Unmatched: {json.dumps(asdict(item))}"
                search = f"{text} 0x{item.address:x} 0x{item.function_start:x}".casefold()
                self._evidence.append((search, text))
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
                json.dumps(asdict(assessment), indent=2),
            )
        if not self._proposals:
            self._write("#reverse-proposals-view", "No proposals; no matching enabled rules.")
        self._write("#reverse-approved-view", json.dumps(annotations, indent=2))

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

    def _update_functions(self) -> None:
        selector = self.query_one("#reverse-function", Select)
        selected = selector.value
        query = self.query_one("#reverse-function-filter", Input).value.strip().casefold()
        functions = () if self._snapshot is None else self._snapshot.analysis.functions
        matches = [
            function
            for function in functions
            if query in f"{function.name} 0x{function.start:x}".casefold()
        ]
        with self.prevent(Select.Changed):
            selector.set_options(
                [(f"0x{function.start:x} {function.name}", function.start) for function in matches]
            )
            selector.value = (
                selected
                if any(function.start == selected for function in matches)
                else matches[0].start if matches else Select.BLANK
            )
        self.query_one("#reverse-function-count", Static).update(
            f"{len(matches)} / {len(functions)} functions"
        )
        self._render_function()

    def _render_function(self) -> None:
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
            view.write("Select a matching function.")
            return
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
            view.write("Load a local SVD to correlate evidence.")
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
        document = await asyncio.to_thread(approve_proposal, snapshot, assessment, index)
        self._render_review(snapshot, document)
        self._status("Proposal approved and saved locally. Ghidra was not modified.")

    async def _export(self) -> None:
        if self._snapshot is None:
            raise ValueError("load an analysis first")
        value = self.query_one("#reverse-export-path", Input).value.strip()
        if not value:
            raise ValueError("enter a new export filename")
        count = await asyncio.to_thread(export_annotations, self._snapshot, Path(value))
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
        document = await asyncio.to_thread(remove_annotation, snapshot, assessment.function_start)
        self._render_review(snapshot, document)
        self._status("Approval removed. Ghidra was not modified.")
