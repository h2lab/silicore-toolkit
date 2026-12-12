# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Auditor-only Textual modal; model-provided text is displayed without markup."""

import json
from collections.abc import Mapping

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from .approval import ApprovalRequest, ApprovalResponse


def _mapping(value: object) -> Mapping[str, object]:
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        return value
    return {}


def _label(key: str) -> str:
    return key.replace("_", " ").capitalize()


def _display_value(value: object) -> str:
    if value is None:
        return "not available"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def _append_details(lines: list[str], label: str, value: object, indent: str = "  ") -> None:
    if isinstance(value, dict):
        lines.append(f"{indent}{label}:")
        if not value:
            lines.append(f"{indent}  - none")
        for key, nested in value.items():
            _append_details(lines, _label(key), nested, f"{indent}  ")
    elif isinstance(value, list):
        lines.append(f"{indent}{label}:")
        if not value:
            lines.append(f"{indent}  - none")
        for item in value:
            if isinstance(item, dict):
                lines.append(f"{indent}  -")
                for key, nested in item.items():
                    _append_details(lines, _label(key), nested, f"{indent}    ")
            elif isinstance(item, list):
                _append_details(lines, "Item", item, f"{indent}  ")
            else:
                lines.append(f"{indent}  - {_display_value(item)}")
    else:
        lines.append(f"{indent}{label}: {_display_value(value)}")


def _format_plan(plan: Mapping[str, object]) -> list[str]:
    lines = ["COMPLETE ORDERED PLAN"]
    for key in ("plan_id", "target_context_id", "rationale"):
        if key in plan:
            _append_details(lines, _label(key), plan[key])

    steps = plan.get("steps")
    if isinstance(steps, list):
        lines.append(f"Steps: {len(steps)}")
        for index, value in enumerate(steps, start=1):
            step = _mapping(value)
            call = _mapping(step.get("call"))
            lines.append(f"  {index}. {_display_value(call.get('name', 'Unknown action'))}")
            if "call_id" in call:
                _append_details(lines, "Call ID", call["call_id"], "     ")
            if "purpose" in step:
                _append_details(lines, "Purpose", step["purpose"], "     ")
            effects = step.get("effects")
            if isinstance(effects, list):
                lines.append(
                    "     Effects: "
                    + (
                        ", ".join(
                            effect.replace("_", " ")
                            for effect in effects
                            if isinstance(effect, str)
                        )
                        or "none"
                    )
                )
            _append_details(lines, "Arguments", call.get("arguments", {}), "     ")
    return lines


def _format_policy(policy: Mapping[str, object]) -> list[str]:
    lines = ["LOCAL POLICY AND RISKS"]
    if "outcome" in policy:
        _append_details(lines, "Outcome", policy["outcome"])
    reasons = policy.get("reasons")
    if isinstance(reasons, list):
        lines.append("Reasons:")
        lines.extend(f"  - {_display_value(reason)}" for reason in reasons)
    return lines


def _format_rpc_calls(calls: object) -> list[str]:
    lines = ["EXACT RPC INVOCATIONS"]
    if not isinstance(calls, list):
        return lines
    for index, value in enumerate(calls, start=1):
        call = _mapping(value)
        method = _display_value(call.get("method", "Unknown method"))
        lines.append(f"  {index}. {method}")
        for key in ("call_id", "timeout"):
            if key in call:
                suffix = " seconds" if key == "timeout" else ""
                _append_details(lines, _label(key), f"{_display_value(call[key])}{suffix}", "     ")
        _append_details(lines, "Parameters", call.get("params", {}), "     ")
    return lines


class ApprovalScreen(ModalScreen[ApprovalResponse | None]):
    """Review the entire immutable chain; Escape and the initial focus reject it."""

    DEFAULT_CSS = """
    ApprovalScreen {
        align: center middle;
        background: $background 70%;
    }
    ApprovalScreen #approval-dialog {
        width: 90%;
        height: 90%;
        border: thick $warning;
        padding: 1 2;
    }
    ApprovalScreen #approval-title {
        height: auto;
        text-style: bold;
    }
    ApprovalScreen VerticalScroll {
        height: 1fr;
        margin: 1 0;
    }
    ApprovalScreen #approval-details {
        height: auto;
    }
    ApprovalScreen #approval-buttons {
        height: 3;
        align-horizontal: right;
    }
    ApprovalScreen Button {
        margin-left: 1;
    }
    """

    BINDINGS = [("escape", "reject", "Reject plan")]

    def __init__(self, request: ApprovalRequest) -> None:
        super().__init__()
        self.request = request

    def compose(self) -> ComposeResult:
        """Show exact ordered actions, arguments, effects, target facts and local risks."""
        payload = _mapping(json.loads(self.request.payload_json))
        lines = [f"Request: {self.request.request_id}", f"SHA-256: {self.request.digest}", ""]
        lines.extend(_format_plan(_mapping(payload.get("plan"))))
        lines.append("")
        lines.extend(_format_policy(_mapping(payload.get("policy"))))
        lines.append("")
        lines.append("TARGET CONTEXT AND PROVENANCE")
        _append_details(lines, "Target", payload.get("context", {}))
        lines.append("")
        lines.extend(_format_rpc_calls(payload.get("rpc_calls")))
        details = "\n".join(lines)
        with Vertical(id="approval-dialog"):
            yield Static(
                "AUDITOR APPROVAL - ENTIRE ACTION CHAIN\n"
                "Target reads can have side effects. Opaque commands may alter the target "
                "or host. There is no rollback.\n"
                "Approval is for one attempt only, subject to live context and policy checks. "
                "Requests expire automatically.",
                id="approval-title",
                markup=False,
            )
            with VerticalScroll():
                yield Static(
                    details,
                    id="approval-details",
                    markup=False,
                )
            with Horizontal(id="approval-buttons"):
                yield Button("Reject", id="approval-reject", variant="default")
                yield Button("Approve entire chain", id="approval-accept", variant="warning")

    def on_mount(self) -> None:
        """Focus the non-authorizing action rather than making Enter approve."""
        self.query_one("#approval-reject", Button).focus()

    def action_reject(self) -> None:
        """Reject without dispatching any part of the chain."""
        self.dismiss(self.request.respond(approved=False))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Return consent only for an explicit click on the approval button."""
        event.stop()
        self.dismiss(self.request.respond(approved=event.button.id == "approval-accept"))
