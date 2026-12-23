# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Angr-backed firmware inventory for the dashboard."""

import hashlib
import importlib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from typing import Any

from ..firmware import FirmwareError, FirmwareImage, FirmwareWorkspace, firmware_input_identity
from ..llm.contracts import JsonObject, JsonValue
from .provider import AnalysisError
from .raw_architecture import RawModel, resolve_raw_model, staged_raw_binary

_MAX_FUNCTIONS = 5000
_MAX_INSTRUCTIONS = 200000
_LIMITATIONS = (
    "The angr CFG is a static, potentially incomplete approximation; unresolved indirect "
    "branches, unsupported instructions and undiscovered functions may be missing.",
    "Memory references are not exported by this provider; an empty list does not mean "
    "that a function has no memory accesses.",
    "This inventory does not perform data-flow tracking, value coverage, or prove execution, "
    "attacker control, or vulnerabilities.",
)


@contextmanager
def verified_angr_project(image: FirmwareImage) -> Iterator[tuple[Any, Any, str, RawModel | None]]:
    """Stage verified firmware and yield a lazily loaded angr project."""
    try:
        protobuf_version_error = importlib.import_module(
            "google.protobuf.runtime_version"
        ).VersionError
        try:
            angr = importlib.import_module("angr")
            engine_errors = (
                angr.errors.AngrError,
                importlib.import_module("cle.errors").CLEError,
                importlib.import_module("pyvex.errors").PyVEXError,
                importlib.import_module("archinfo.archerror").ArchError,
                importlib.import_module("capstone").CsError,
            )
        except protobuf_version_error as error:
            raise AnalysisError(
                "angr has an incompatible Protobuf runtime; reinstall the toolkit "
                f"and its dependencies in the dashboard environment: {error}"
            ) from error
    except (ImportError, OSError) as error:
        raise AnalysisError(
            "angr or a required dependency cannot be imported; "
            f"reinstall silicore-toolkit and its dependencies: {error}"
        ) from error
    try:
        selected = FirmwareWorkspace(image.directory.parent).get_image(image.image_id)
        if selected is None or selected.directory != image.directory:
            raise AnalysisError("firmware image is missing or is not in its workspace")
        digest, load_address = firmware_input_identity(selected)
        artifacts = selected.manifest["artifacts"]
        if load_address is not None:
            with staged_raw_binary(selected) as (staged, base, size, raw_digest):
                model = resolve_raw_model(selected, staged, base, size, raw_digest)
                project = angr.Project(
                    str(staged),
                    auto_load_libs=False,
                    main_opts={
                        "backend": "blob",
                        "arch": model.angr_architecture,
                        "base_addr": base,
                        "entry_point": model.entry,
                    },
                )
                yield angr, project, raw_digest, model
        else:
            if len(artifacts) != 1 or artifacts[0]["format"] != "elf":
                raise AnalysisError("angr analysis requires one unambiguous ELF artifact")
            source = selected.directory / artifacts[0]["path"]
            with TemporaryDirectory(prefix="silicore-angr-") as directory:
                staged = Path(directory) / "firmware.elf"
                shutil.copyfile(source, staged)
                with staged.open("rb") as stream:
                    staged_digest = hashlib.file_digest(stream, "sha256").hexdigest()
                if staged_digest != digest:
                    raise AnalysisError("firmware artifact changed while staging for angr")
                project = angr.Project(str(staged), auto_load_libs=False)
                yield angr, project, digest, None
        current_digest, _ = firmware_input_identity(selected)
        if current_digest != digest:
            raise AnalysisError("firmware image changed during angr analysis")
    except FirmwareError as error:
        raise AnalysisError(f"cannot verify firmware image for angr: {error}") from error
    except OSError as error:
        raise AnalysisError(f"cannot read or stage firmware for angr: {error}") from error
    except engine_errors as error:
        raise AnalysisError(f"angr could not analyze the firmware: {error}") from error


class AngrProvider:
    """Produce a bounded static firmware inventory without Ghidra or Java."""

    provider_id = "angr"

    def explore_paths(
        self, image: FirmwareImage, operation: str, arguments: JsonObject
    ) -> JsonObject:
        """Perform bounded symbolic exploration of a verified firmware image."""
        from .angr_paths import explore_paths

        return explore_paths(image, operation, arguments)

    def analyze(self, image: FirmwareImage) -> JsonObject:
        """Analyze verified firmware and return a bounded, explicitly partial inventory.

        Parameters
        ----------
        image : FirmwareImage
            Selected firmware workspace entry.

        Returns
        -------
        JsonObject
            Version-1 inventory bound to the input digest and including limitations.

        Raises
        ------
        AnalysisError
            If the image is invalid, unsupported, or analysis cannot be completed.
        """
        with verified_angr_project(image) as (angr, project, digest, raw_model):
            cfg = project.analyses.CFGFast(
                normalize=True, force_complete_scan=False, resolve_indirect_jumps=False
            )
            result = self._export(project, cfg, image.image_id, digest, angr.__version__, raw_model)
        return result

    @staticmethod
    def _export(
        project: Any,
        cfg: Any,
        image_id: str,
        digest: str,
        version: str,
        raw_model: RawModel | None = None,
    ) -> JsonObject:
        thumb = project.arch.name.startswith("ARM") and project.arch.bits == 32
        if project.arch.memory_endness not in {"Iend_LE", "Iend_BE"}:
            raise AnalysisError("angr reported an unsupported memory byte order")
        call_group = importlib.import_module("capstone").CS_GRP_CALL

        def address(value: int) -> int:
            return value & ~1 if thumb else value

        functions: list[JsonValue] = []
        instruction_count = 0
        empty_blocks = 0
        incomplete_blocks = 0
        unresolved_calls = 0
        omitted_functions = 0
        for function in sorted(cfg.kb.functions.values(), key=lambda item: item.addr):
            if not project.loader.main_object.contains_addr(address(function.addr)):
                continue
            if len(functions) >= _MAX_FUNCTIONS:
                raise AnalysisError(f"angr function limit exceeded ({_MAX_FUNCTIONS})")
            instructions: list[JsonValue] = []
            calls: list[JsonValue] = []
            basic_blocks: list[JsonValue] = []
            nodes = {node.addr: node for node in function.graph.nodes}
            call_sites = set(function.get_call_sites())
            end = address(function.addr)
            for block in sorted(function.blocks, key=lambda item: item.addr):
                if block.size <= 0:
                    empty_blocks += 1
                    continue
                block_start = address(block.addr)
                block_end = block_start + block.size
                end = max(end, block_end)
                decoded = list(block.capstone.insns)
                complete = sum(len(item.bytes) for item in decoded) == block.size
                if not complete:
                    incomplete_blocks += 1
                for instruction in decoded:
                    instruction_count += 1
                    if instruction_count > _MAX_INSTRUCTIONS:
                        raise AnalysisError(
                            f"angr instruction limit exceeded ({_MAX_INSTRUCTIONS})"
                        )
                    instructions.append(
                        {
                            "address": address(instruction.address),
                            "bytes": bytes(instruction.bytes).hex(),
                            "mnemonic": instruction.mnemonic,
                            "operands": [instruction.op_str] if instruction.op_str else [],
                        }
                    )
                node = nodes.get(block.addr)
                successors: list[JsonValue] = (
                    list[JsonValue](
                        sorted(address(item.addr) for item in function.graph.successors(node))
                    )
                    if node is not None
                    else []
                )
                basic_blocks.append(
                    {"start": block_start, "end": block_end, "successors": successors}
                )
                if block.addr in call_sites:
                    target = function.get_call_target(block.addr)
                    call_instructions = [item for item in decoded if item.group(call_group)]
                    if target is None or not complete or len(call_instructions) != 1:
                        unresolved_calls += 1
                    else:
                        callee = cfg.kb.functions.get(target)
                        calls.append(
                            {
                                "source": address(call_instructions[0].address),
                                "target": address(target),
                                "target_name": callee.name if callee is not None else None,
                            }
                        )
            if end <= address(function.addr):
                omitted_functions += 1
                continue
            functions.append(
                {
                    "start": address(function.addr),
                    "end": end,
                    "name": function.name,
                    "instructions": instructions,
                    "memory_references": [],
                    "calls": calls,
                    "basic_blocks": basic_blocks,
                }
            )
        if not functions:
            raise AnalysisError("angr did not recover any firmware functions")
        limitations: list[JsonValue] = list(_LIMITATIONS)
        if raw_model is not None:
            limitations.append(raw_model.limitation())
        limitations.append(f"Inventory generated with angr {version} using CFGFast.")
        limitations.append(
            f"angr reported {empty_blocks} empty block(s), {incomplete_blocks} incompletely "
            f"decoded block(s), {unresolved_calls} unresolved call site(s), and "
            f"{omitted_functions} function(s) without a recoverable body."
        )
        main = project.loader.main_object
        return {
            "schema_version": 1,
            "provider": "angr",
            "input": {"image_id": image_id, "sha256": digest},
            "program": {
                "name": "firmware.bin" if raw_model is not None else "firmware.elf",
                "format": "BIN" if raw_model is not None else "ELF",
                "language_id": project.arch.name,
                "compiler_spec_id": "unknown",
                "endianness": "little" if project.arch.memory_endness == "Iend_LE" else "big",
                "image_base": main.mapped_base,
            },
            "functions": functions,
            "limitations": limitations,
        }
