# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Textual review screen for local firmware-analysis evidence."""

import asyncio
from dataclasses import asdict
import json
from pathlib import Path

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import Button, Checkbox, Input, RichLog, Select, Static, TabbedContent, TabPane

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


class ReverseScreen(Screen[None]):
    """Review firmware, static functions, MMIO evidence and explicit name proposals."""

    DEFAULT_CSS = """
    ReverseScreen { layout: vertical; }
    ReverseScreen #reverse-settings { height: auto; }
    ReverseScreen .reverse-row { height: 3; }
    ReverseScreen Select, ReverseScreen Input { width: 1fr; }
    ReverseScreen #reverse-tabs { height: 1fr; }
    ReverseScreen RichLog { height: 1fr; }
    ReverseScreen #reverse-status { height: auto; min-height: 1; }
    """
    BINDINGS = [("escape", "close_review", "Close reverse review")]

    def __init__(self, workspace: FirmwareWorkspace, skills_directory: Path | None) -> None:
        super().__init__()
        self._workspace = workspace
        self._skills_directory = skills_directory
        self._images: tuple[FirmwareImage, ...] = ()
        self._snapshot: ReverseSnapshot | None = None
        self._proposals: list[tuple[FunctionHardwareAssessment, int]] = []

    def compose(self) -> ComposeResult:
        """Create the evidence tabs and explicitly authorized annotation actions."""
        with Vertical(id="reverse-settings"):
            yield Static("FIRMWARE REVERSE REVIEW — static evidence, not proof of execution")
            with Horizontal(classes="reverse-row"):
                yield Select[str]([], prompt="Select an image", id="reverse-image")
                yield Input(value="ghidra", placeholder="Analysis provider", id="reverse-provider")
                yield Button("Refresh images", id="reverse-refresh")
            with Horizontal(classes="reverse-row"):
                yield Input(placeholder="Local SVD path (optional)", id="reverse-svd")
                yield Checkbox("Indirect", id="reverse-indirect")
                yield Button("Load", id="reverse-load", variant="primary")
            with Horizontal(classes="reverse-row"):
                yield Input(
                    value=str(self._skills_directory) if self._skills_directory else "",
                    placeholder="Skills directory (optional)",
                    id="reverse-skills",
                )
            with Horizontal(classes="reverse-row"):
                yield Select[int]([], prompt="Select a proposal", id="reverse-proposal")
                yield Button("Approve selected", id="reverse-approve", variant="warning")
                yield Button("Remove approval", id="reverse-remove")
            with Horizontal(classes="reverse-row"):
                yield Input(placeholder="Export path (new file)", id="reverse-export-path")
                yield Button("Export approved", id="reverse-export")
                yield Button("Close", id="reverse-close")
            yield Static(
                "Select an image and load its saved analysis.", id="reverse-status", markup=False
            )
        with TabbedContent(id="reverse-tabs"):
            with TabPane("Firmware", id="reverse-tab-image"):
                yield RichLog(id="reverse-image-view", wrap=True, markup=False)
            with TabPane("Functions", id="reverse-tab-functions"):
                yield RichLog(id="reverse-functions-view", wrap=True, markup=False)
            with TabPane("Peripherals", id="reverse-tab-peripherals"):
                yield RichLog(id="reverse-peripherals-view", wrap=True, markup=False)
            with TabPane("Registers", id="reverse-tab-registers"):
                yield RichLog(id="reverse-registers-view", wrap=True, markup=False)
            with TabPane("Evidence", id="reverse-tab-evidence"):
                yield RichLog(id="reverse-evidence-view", wrap=True, markup=False)
            with TabPane("Proposals", id="reverse-tab-proposals"):
                yield RichLog(id="reverse-proposals-view", wrap=True, markup=False)
            with TabPane("Approved", id="reverse-tab-approved"):
                yield RichLog(id="reverse-approved-view", wrap=True, markup=False)

    async def on_mount(self) -> None:
        """List local images without requiring a target."""
        await self._refresh_images()

    def action_close_review(self) -> None:
        """Return to the main dashboard."""
        self.dismiss()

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
            if event.button.id == "reverse-close":
                self.dismiss()
            elif event.button.id == "reverse-refresh":
                await self._refresh_images()
            elif event.button.id == "reverse-load":
                await self._load()
            elif event.button.id == "reverse-approve":
                await self._approve()
            elif event.button.id == "reverse-remove":
                await self._remove()
            elif event.button.id == "reverse-export":
                await self._export()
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
        self._status(
            f"Loaded {image.image_id}; {len(snapshot.analysis.functions)} function(s). "
            "Static evidence does not establish runtime execution."
        )

    def _write(self, selector: str, text: str) -> None:
        self.query_one(selector, RichLog).write(Text(text))

    def _clear_review(self) -> None:
        self._snapshot = None
        self._proposals.clear()
        self.query_one("#reverse-proposal", Select).set_options([])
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
        for function in snapshot.analysis.functions:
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
        profile = snapshot.profile
        if profile is None:
            for view in ("peripherals", "registers", "evidence", "proposals"):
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
                    self._write(
                        "#reverse-evidence-view",
                        json.dumps(
                            {"function": function_profile.function_name, **asdict(access)},
                            indent=2,
                        ),
                    )
            for item in profile.unmatched_references:
                self._write("#reverse-evidence-view", f"Unmatched: {json.dumps(asdict(item))}")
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
