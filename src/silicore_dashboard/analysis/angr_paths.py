# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded symbolic exploration of verified local firmware."""

import re
from typing import Any

from ..firmware import FirmwareImage
from ..llm.contracts import JsonObject, JsonValue
from .angr import verified_angr_project
from .provider import AnalysisError

_MAX_STATES = 16
_MAX_PATHS = 4
_MAX_STEPS = 256
_MAX_CONSTRAINTS = 32
_REGISTER = re.compile(r"([A-Za-z][A-Za-z0-9_]*)=(0[xX][0-9a-fA-F]+|[0-9]+)")


def _address(value: JsonValue, name: str) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**64:
        return value
    if not isinstance(value, str) or re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", value) is None:
        raise AnalysisError(f"{name} must be a hexadecimal address")
    return int(value, 16)


def explore_paths(image: FirmwareImage, operation: str, arguments: JsonObject) -> JsonObject:
    """Explore instruction paths under explicitly reported initial assumptions."""
    if operation not in {"paths", "check-path", "reachability"}:
        raise AnalysisError(f"unknown symbolic exploration operation: {operation}")
    start = _address(arguments.get("start"), "start")
    target = _address(arguments.get("target"), "target") if operation != "check-path" else None
    requested = arguments.get("path", [])
    if not isinstance(requested, list) or len(requested) > _MAX_STEPS + 1:
        raise AnalysisError("path must contain at most 257 instruction addresses")
    path = [_address(value, "path") for value in requested]
    if operation == "check-path" and (not path or path[0] != start):
        raise AnalysisError("path must start with the supplied start address")
    registers = arguments.get("registers", [])
    if not isinstance(registers, list) or len(registers) > 16:
        raise AnalysisError("registers must contain at most 16 register=value constraints")
    steps = arguments.get("max_steps", 64)
    if isinstance(steps, bool) or not isinstance(steps, int) or not 1 <= steps <= _MAX_STEPS:
        raise AnalysisError("max_steps must be between 1 and 256")

    with verified_angr_project(image) as (angr, project, digest, raw_model):

        def mapped(address: int) -> bool:
            is_arm = project.arch.name.startswith("ARM") and project.arch.bits == 32
            return bool(
                project.loader.main_object.contains_addr(address & ~1 if is_arm else address)
            )

        if not mapped(start) or (target is not None and not mapped(target)):
            raise AnalysisError("start and target must be mapped inside the firmware main object")
        state = project.factory.blank_state(
            addr=start,
            add_options={
                angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS,
                angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
            },
        )
        for item in registers:
            match = _REGISTER.fullmatch(item) if isinstance(item, str) else None
            if match is None:
                raise AnalysisError("register constraints must have the form NAME=VALUE")
            name, literal = match.groups()
            register = project.arch.registers.get(name)
            if register is None:
                raise AnalysisError(f"unknown register: {name}")
            offset, size = register
            if offset == project.arch.ip_offset:
                raise AnalysisError("instruction pointer is specified by start, not a register")
            value = int(literal, 16 if literal.lower().startswith("0x") else 10)
            if value >= 1 << (size * 8):
                raise AnalysisError(f"value does not fit register {name}")
            state.solver.add(state.registers.load(name) == value)
        satisfiable = bool(state.solver.satisfiable())
        active: list[tuple[Any, list[int]]] = [(state, [start])] if satisfiable else []
        found: list[JsonValue] = []
        truncated = False
        unconstrained = 0
        executed = 0
        for step in range(steps + 1):
            pending: list[tuple[Any, list[int]]] = []
            for current, trace in active:
                matches = trace == path if operation == "check-path" else current.addr == target
                if matches:
                    constraints = current.solver.constraints
                    found.append(
                        {
                            "path": [f"0x{address:x}" for address in trace],
                            "satisfiable": bool(current.solver.satisfiable()),
                            "constraints": [
                                str(item)[:512] for item in constraints[:_MAX_CONSTRAINTS]
                            ],
                            "constraints_truncated": len(constraints) > _MAX_CONSTRAINTS
                            or any(len(str(item)) > 512 for item in constraints[:_MAX_CONSTRAINTS]),
                        }
                    )
                    if len(found) >= _MAX_PATHS or operation in {"check-path", "reachability"}:
                        truncated = truncated or bool(pending or len(active) > 1)
                        break
                    continue
                if step == steps:
                    truncated = True
                    continue
                if operation == "check-path" and (
                    len(trace) >= len(path) or trace != path[: len(trace)]
                ):
                    continue
                successors = project.factory.successors(current, num_inst=1)
                executed += 1
                unconstrained += len(successors.unconstrained_successors)
                for successor in successors.flat_successors:
                    if len(pending) >= _MAX_STATES:
                        truncated = True
                        break
                    pending.append((successor, [*trace, successor.addr]))
            if found and (len(found) >= _MAX_PATHS or operation in {"check-path", "reachability"}):
                break
            active = pending
            if not active:
                break
        return {
            "image_id": image.image_id,
            "sha256": digest,
            "provider": "angr",
            "operation": operation,
            "status": (
                "found" if found else ("initial_unsatisfiable" if not satisfiable else "unknown")
            ),
            "paths": found,
            "steps_executed": executed,
            "max_steps": steps,
            "max_active_states": _MAX_STATES,
            "truncated": truncated,
            "unconstrained_successors": unconstrained,
            "assumptions": {
                "start": f"0x{start:x}",
                "registers": registers,
                "initial_state": "angr blank state with architecture defaults and firmware-backed "
                "memory; uninitialized registers and memory are symbolic",
                "raw_model": raw_model.limitation() if raw_model is not None else None,
            },
            "limitations": [
                "Local symbolic model only; not evidence of live target execution or firmware identity.",
                "Missing paths are inconclusive; unsupported instructions, indirect control flow, "
                "external calls, symbolic memory and exploration bounds can affect results.",
                "Paths are instruction addresses; ARM Thumb addresses retain the mode bit.",
            ],
        }
