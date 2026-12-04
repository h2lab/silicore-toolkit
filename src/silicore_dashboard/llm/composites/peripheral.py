# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Prepare explicitly selected peripheral reads from bounded SVD metadata."""

import hashlib
import json
import re
from uuid import NAMESPACE_OID, uuid5

from ..contracts import ActionPlan, JsonObject, PlannedAction, ToolCall
from ..tools import ToolCatalogue, ToolValidationError
from .core import CompositeGroup, CompositePlan


def prepare_metadata_plan(
    plan: ActionPlan, catalogue: ToolCatalogue
) -> tuple[ActionPlan, dict[str, ToolCall]]:
    """Validate the entire plan and substitute metadata-only preparation calls."""
    prepared = tuple(catalogue.prepare(step.call) for step in plan.steps)
    if any(call.name == "svd_read_register" for call in prepared):
        raise ToolValidationError("SVD register reads require a prepared peripheral inspection")
    used = {step.call.call_id for step in plan.steps}
    selections: dict[str, ToolCall] = {}
    steps: list[PlannedAction] = []
    for step, call in zip(plan.steps, prepared):
        if call.name != "inspect_peripheral":
            steps.append(step)
            continue
        args = call.tool_call().arguments
        child_id = f"composite-{uuid5(NAMESPACE_OID, f'{plan.plan_id}:{call.call_id}:svd').hex}"
        while child_id in used:
            child_id += "-"
        used.add(child_id)
        metadata_args: JsonObject = {
            "peripheral": args["peripheral"],
            "include_fields": args["include_fields"],
            "timeout": args["timeout"],
        }
        if "registers" in args:
            metadata_args["registers"] = args["registers"]
        child = ToolCall(child_id, "svd_inspect", metadata_args)
        selections[call.call_id] = child
        steps.append(PlannedAction(child, "Prepare SVD metadata before final policy and approval"))
    return (
        ActionPlan(plan.plan_id, plan.target_context_id, plan.rationale, tuple(steps)),
        selections,
    )


def expand_peripheral_plan(
    original: ActionPlan,
    preliminary: ActionPlan,
    selections: dict[str, ToolCall],
    metadata: dict[str, object],
    catalogue: ToolCatalogue,
) -> CompositePlan:
    """Validate prepared SVD data and create exact individually gated reads."""
    used = {step.call.call_id for step in preliminary.steps}
    used.update(step.call.call_id for step in original.steps)
    expanded: list[PlannedAction] = []
    groups: list[CompositeGroup] = []
    for step, prep_step in zip(original.steps, preliminary.steps):
        child = selections.get(step.call.call_id)
        if child is None:
            expanded.append(prep_step)
            continue
        args = catalogue.prepare(step.call).tool_call().arguments
        data = metadata[step.call.call_id]
        entries = validate_metadata(data, args)
        children = [child]
        expanded.append(prep_step)
        if args["include_values"] is True:
            assert isinstance(data, dict)
            for entry in entries:
                base, offset, size, name = (
                    data["base_address"],
                    entry["address_offset"],
                    entry["size"],
                    entry["name"],
                )
                assert isinstance(base, int) and isinstance(offset, int)
                assert isinstance(size, int) and isinstance(name, str)
                address = base + offset
                if (
                    data["address_unit_bits"] != 8
                    or size not in (8, 16, 32, 64)
                    or address < 0
                    or address + size // 8 > 2**64
                    or address % (size // 8)
                    or entry["access"] not in (None, "read-only", "read-write", "read-writeOnce")
                ):
                    raise ToolValidationError(
                        f"SVD register {entry['name']} has invalid address, size or access"
                    )
                identity = f"{original.plan_id}:{step.call.call_id}:{name}"
                child_id = f"composite-{uuid5(NAMESPACE_OID, identity).hex}"
                while child_id in used:
                    child_id += "-"
                used.add(child_id)
                read = ToolCall(
                    child_id,
                    "svd_read_register",
                    {
                        "peripheral": args["peripheral"],
                        "registers": args["registers"],
                        "include_fields": args["include_fields"],
                        "fingerprint": data["fingerprint"],
                        "register": name,
                        "register_access": entry["access"] or "unknown",
                        "address": address,
                        "length": size // 8,
                        "timeout": args["timeout"],
                    },
                )
                catalogue.prepare(read)
                children.append(read)
                expanded.append(PlannedAction(read, step.purpose))
        groups.append(CompositeGroup(step.call.call_id, tuple(children)))
    return CompositePlan(
        original,
        ActionPlan(
            original.plan_id, original.target_context_id, original.rationale, tuple(expanded)
        ),
        tuple(groups),
    )


def validate_metadata(data: object, args: JsonObject) -> list[JsonObject]:
    """Validate bounded SVD metadata against the original selection."""
    if not isinstance(data, dict):
        raise ToolValidationError("malformed SVD metadata")
    if isinstance(data.get("error"), str):
        raise ToolValidationError(f"SVD inspection failed: {data['error']}")
    expected = {
        "device",
        "address_unit_bits",
        "peripheral",
        "base_address",
        "registers",
        "total_registers",
        "truncated",
        "fields_included",
        "fingerprint",
    }
    if set(data) != expected:
        raise ToolValidationError("malformed SVD metadata")
    try:
        encoded = json.dumps(
            {key: value for key, value in data.items() if key != "fingerprint"},
            sort_keys=True,
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError) as error:
        raise ToolValidationError("SVD metadata is not valid JSON") from error
    fingerprint = data["fingerprint"]
    if (
        len(encoded) > 48 * 1024
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None
        or hashlib.sha256(encoded).hexdigest() != fingerprint
        or not isinstance(data["peripheral"], str)
        or data["peripheral"].casefold() != str(args["peripheral"]).casefold()
        or data["fields_included"] is not args["include_fields"]
        or not isinstance(data["registers"], list)
        or len(data["registers"]) > 16
        or not isinstance(data["base_address"], int)
        or isinstance(data["base_address"], bool)
        or data["base_address"] < 0
        or not isinstance(data["address_unit_bits"], int)
        or isinstance(data["address_unit_bits"], bool)
        or not isinstance(data["device"], str)
        or not isinstance(data["total_registers"], int)
        or isinstance(data["total_registers"], bool)
        or data["total_registers"] < len(data["registers"])
        or not isinstance(data["truncated"], bool)
    ):
        raise ToolValidationError("malformed or inconsistent SVD metadata")
    entries: list[JsonObject] = []
    for entry in data["registers"]:
        if (
            not isinstance(entry, dict)
            or set(entry) != {"name", "description", "address_offset", "size", "access", "fields"}
            or not isinstance(entry.get("name"), str)
            or not isinstance(entry.get("description"), str)
            or not isinstance(entry.get("address_offset"), int)
            or isinstance(entry.get("address_offset"), bool)
            or entry["address_offset"] < 0
            or not isinstance(entry.get("size"), int)
            or isinstance(entry.get("size"), bool)
            or entry["size"] <= 0
            or entry.get("access") is not None
            and not isinstance(entry.get("access"), str)
            or not isinstance(entry.get("fields"), list)
            or len(entry["fields"]) > 64
            or args["include_fields"] is False
            and bool(entry["fields"])
        ):
            raise ToolValidationError("malformed SVD register metadata")
        for field in entry["fields"]:
            if (
                not isinstance(field, dict)
                or set(field) != {"name", "description", "bit_offset", "bit_width", "access"}
                or not isinstance(field.get("name"), str)
                or not isinstance(field.get("description"), str)
                or not isinstance(field.get("bit_offset"), int)
                or isinstance(field.get("bit_offset"), bool)
                or not isinstance(field.get("bit_width"), int)
                or isinstance(field.get("bit_width"), bool)
                or field["bit_offset"] < 0
                or field["bit_width"] <= 0
                or field["bit_offset"] + field["bit_width"] > entry["size"]
                or field.get("access") is not None
                and not isinstance(field.get("access"), str)
            ):
                raise ToolValidationError("malformed SVD field metadata")
        entries.append(entry)
    names = [str(entry["name"]).casefold() for entry in entries]
    requested = args.get("registers")
    if len(set(names)) != len(names) or (
        isinstance(requested, list) and names != [str(name).casefold() for name in requested]
    ):
        raise ToolValidationError("SVD register selection does not match the request")
    return entries


def validate_read_response(response: object, call: ToolCall, metadata: object) -> None:
    """Reject malformed register values and inconsistent field decoding."""
    if not isinstance(response, dict) or not isinstance(metadata, dict):
        raise ValueError("malformed SVD register response")
    if isinstance(response.get("error"), str):
        raise ValueError(response["error"])
    address, length = call.arguments["address"], call.arguments["length"]
    raw = response.get("bytes")
    if (
        not isinstance(address, int)
        or not isinstance(length, int)
        or isinstance(response.get("address"), bool)
        or isinstance(response.get("length"), bool)
        or response.get("address") != address
        or response.get("length") != length
        or not isinstance(raw, str)
        or re.fullmatch(r"[0-9a-f]{%d}" % (length * 2), raw) is None
    ):
        raise ValueError("malformed SVD register byte range")
    data = bytes.fromhex(raw)
    little, big = int.from_bytes(data, "little"), int.from_bytes(data, "big")
    if (
        isinstance(response.get("little_endian"), bool)
        or isinstance(response.get("big_endian"), bool)
        or response.get("little_endian") != little
        or response.get("big_endian") != big
    ):
        raise ValueError("inconsistent SVD register byte order values")
    registers = metadata.get("registers")
    if not isinstance(registers, list):
        raise ValueError("missing prepared SVD register metadata")
    matching = [
        entry
        for entry in registers
        if isinstance(entry, dict) and entry.get("name") == call.arguments["register"]
    ]
    if len(matching) != 1 or not isinstance(matching[0].get("fields"), list):
        raise ValueError("missing prepared SVD field metadata")
    fields = matching[0]["fields"]
    expected = [
        {
            "name": field["name"],
            "little_endian": (little >> field["bit_offset"]) & ((1 << field["bit_width"]) - 1),
            "big_endian": (big >> field["bit_offset"]) & ((1 << field["bit_width"]) - 1),
        }
        for field in fields
    ]
    actual = response.get("fields")
    if (
        not isinstance(actual, list)
        or any(
            not isinstance(field, dict)
            or isinstance(field.get("little_endian"), bool)
            or isinstance(field.get("big_endian"), bool)
            for field in actual
        )
        or actual != expected
    ):
        raise ValueError("inconsistent SVD field values")
