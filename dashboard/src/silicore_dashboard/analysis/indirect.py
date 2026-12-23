# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Versioned persistence and validation of reconstructed firmware references."""

import hashlib
import json
from pathlib import Path
import re
from typing import Literal, cast
from uuid import uuid4

from jsonschema import Draft202012Validator, ValidationError

from silicore_analysis import (
    FirmwareAnalysis,
    IndirectArgument,
    IndirectReference,
    ReturnCall,
    SnapshotRead,
)

from ..firmware import FirmwareImage
from ..llm.contracts import JsonObject
from .provider import AnalysisError, _write_immutable_result, verify_analysis_input

_MAX_RESULT_BYTES = 16 * 1024 * 1024


def indirect_references(result: JsonObject) -> tuple[IndirectReference, ...]:
    """Convert an already validated indirect result to provider-neutral evidence."""
    references: list[IndirectReference] = []
    for item in cast(list[JsonObject], result["references"]):
        operation: Literal["read", "write"]
        if item["operation"] == "read":
            operation = "read"
        elif item["operation"] == "write":
            operation = "write"
        else:
            raise AnalysisError("indirect analysis contains an invalid operation")
        references.append(
            IndirectReference(
                function_address=cast(int, item["function_address"]),
                instruction_address=cast(int, item["instruction_address"]),
                address=cast(int, item["address"]),
                operation=operation,
                caller_address=cast(int | None, item["caller_address"]),
                callsite_address=cast(int | None, item["callsite_address"]),
                arguments=tuple(
                    IndirectArgument(cast(int, argument["slot"]), cast(int, argument["value"]))
                    for argument in cast(list[JsonObject], item["arguments"])
                ),
                snapshot_reads=tuple(
                    SnapshotRead(
                        cast(int, read["address"]),
                        cast(int, read["size"]),
                        cast(int, read["value"]),
                    )
                    for read in cast(list[JsonObject], item["snapshot_reads"])
                ),
                return_calls=tuple(
                    ReturnCall(
                        cast(int, call["caller"]),
                        cast(int, call["instruction"]),
                        cast(int, call["callee"]),
                        cast(int, call["return_value"]),
                    )
                    for call in cast(list[JsonObject], item["return_calls"])
                ),
            )
        )
    return tuple(references)


def reconstruction_json(reference: IndirectReference | None) -> JsonObject | None:
    """Serialize a reconstructed reference's evidence without losing context."""
    if reference is None:
        return None
    return {
        "caller_address": reference.caller_address,
        "callsite_address": reference.callsite_address,
        "arguments": [
            {"slot": argument.slot, "value": argument.value} for argument in reference.arguments
        ],
        "snapshot_reads": [
            {"address": read.address, "size": read.size, "value": read.value}
            for read in reference.snapshot_reads
        ],
        "return_calls": [
            {
                "caller": call.caller,
                "instruction": call.instruction,
                "callee": call.callee,
                "return_value": call.return_value,
            }
            for call in reference.return_calls
        ],
    }


def _validate(value: object, analysis: FirmwareAnalysis, analysis_digest: str) -> JsonObject:
    schema_path = Path(__file__).parents[1] / "schemas" / "firmware-indirect-v1.schema.json"
    try:
        schema = json.loads(schema_path.read_bytes())
        Draft202012Validator(schema).validate(value)
    except (OSError, UnicodeError, json.JSONDecodeError, ValidationError) as error:
        raise AnalysisError(f"invalid indirect analysis result: {error}") from error
    result = cast(JsonObject, value)
    identity = cast(JsonObject, result["input"])
    if (
        result["provider"] != analysis.provider
        or identity["image_id"] != analysis.image_id
        or identity["sha256"] != analysis.sha256
        or identity["analysis_sha256"] != analysis_digest
    ):
        raise AnalysisError("indirect analysis is stale or belongs to a different firmware result")
    total = cast(int, result["functions_total"])
    scanned = cast(int, result["functions_scanned"])
    if scanned > total:
        raise AnalysisError("indirect analysis scanned count exceeds its function count")
    if scanned != total and result["truncation_reason"] is None:
        raise AnalysisError("incomplete indirect analysis must report its truncation reason")
    if total != len(analysis.functions):
        raise AnalysisError("Ghidra functions changed; rerun firmware analysis")
    functions = {function.start: function for function in analysis.functions}
    instructions = {
        function.start: {instruction.address for instruction in function.instructions}
        for function in analysis.functions
    }
    for item in cast(list[JsonObject], result["references"]):
        function_address = cast(int, item["function_address"])
        function = functions.get(function_address)
        if (
            function is None
            or function.name != item["function"]
            or item["instruction_address"] not in instructions[function_address]
        ):
            raise AnalysisError(
                "indirect analysis does not match the saved function listing; rerun firmware analysis"
            )
        caller = cast(int | None, item["caller_address"])
        arguments = cast(list[JsonObject], item["arguments"])
        reads = cast(list[JsonObject], item["snapshot_reads"])
        calls = cast(list[JsonObject], item["return_calls"])
        if (
            (caller is None and (arguments or not (reads or calls)))
            or (caller is not None and not arguments)
            or len({argument["slot"] for argument in arguments}) != len(arguments)
        ):
            raise AnalysisError("indirect analysis contains inconsistent provenance")
        for read in reads:
            address, size, value = (
                cast(int, read["address"]),
                cast(int, read["size"]),
                cast(int, read["value"]),
            )
            if address + size > 1 << 64 or value >= 1 << (8 * size):
                raise AnalysisError("indirect analysis contains an invalid snapshot read")
        if caller is not None:
            if caller not in instructions or item["callsite_address"] not in instructions[caller]:
                raise AnalysisError("indirect analysis call site does not match saved functions")
    return result


def _result_path(image: FirmwareImage, provider: str) -> Path:
    if re.fullmatch(r"[a-z][a-z0-9-]*", provider) is None:
        raise AnalysisError("invalid analysis provider identifier")
    try:
        root = (image.directory / "analysis").resolve(strict=True)
        root.relative_to(image.directory.resolve(strict=True))
    except (OSError, ValueError, RuntimeError) as error:
        raise AnalysisError(
            "firmware analysis directory is unavailable or outside its image"
        ) from error
    return root / f"{provider}-indirect-v1.json"


def save_indirect_result(
    image: FirmwareImage, analysis: FirmwareAnalysis, analysis_digest: str, scan: JsonObject
) -> None:
    """Validate and atomically persist one scan bound to the saved analysis."""
    if not isinstance(scan, dict):
        raise AnalysisError("indirect analysis result must be a JSON object")
    document: JsonObject = {
        **scan,
        "schema_version": 1,
        "provider": analysis.provider,
        "input": {
            "image_id": analysis.image_id,
            "sha256": analysis.sha256,
            "analysis_sha256": analysis_digest,
        },
    }
    _validate(document, analysis, analysis_digest)
    verify_analysis_input(image, analysis, analysis.provider)
    destination = _result_path(image, analysis.provider)
    base = destination.parent / f"{analysis.provider}-v1.json"
    try:
        if hashlib.sha256(base.read_bytes()).hexdigest() != analysis_digest:
            raise AnalysisError("firmware analysis changed during indirect analysis")
        encoded = json.dumps(document, indent=2, ensure_ascii=True).encode("ascii") + b"\n"
        if len(encoded) > _MAX_RESULT_BYTES:
            raise AnalysisError("indirect analysis result exceeds the 16 MiB limit")
        digest = hashlib.sha256(encoded).hexdigest()
        _write_immutable_result(
            destination.with_name(f"{analysis.provider}-indirect-snapshot-{digest}.json"), encoded
        )
        temporary = destination.parent / f".{analysis.provider}-indirect-{uuid4().hex}.tmp"
        try:
            with temporary.open("xb") as output:
                output.write(encoded)
            verify_analysis_input(image, analysis, analysis.provider)
            if hashlib.sha256(base.read_bytes()).hexdigest() != analysis_digest:
                raise AnalysisError("firmware analysis changed during indirect analysis")
            temporary.replace(destination)
        finally:
            temporary.unlink(missing_ok=True)
    except OSError as error:
        raise AnalysisError(f"cannot persist indirect analysis: {error}") from error


def load_indirect_result(
    image: FirmwareImage,
    analysis: FirmwareAnalysis,
    analysis_digest: str,
    *,
    snapshot_sha256: str | None = None,
) -> tuple[JsonObject, str]:
    """Load a verified indirect result and return it with its content digest."""
    path = _result_path(image, analysis.provider)
    if snapshot_sha256 is not None:
        if re.fullmatch(r"[0-9a-f]{64}", snapshot_sha256) is None:
            raise AnalysisError("invalid archived indirect analysis digest")
        path = path.with_name(f"{analysis.provider}-indirect-snapshot-{snapshot_sha256}.json")
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(path.parent)
        if resolved.stat().st_size > _MAX_RESULT_BYTES:
            raise AnalysisError("indirect analysis result exceeds the 16 MiB limit")
        with resolved.open("rb") as source:
            data = source.read(_MAX_RESULT_BYTES + 1)
        if len(data) > _MAX_RESULT_BYTES:
            raise AnalysisError("indirect analysis result exceeds the 16 MiB limit")
        result = json.loads(data)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, RuntimeError) as error:
        raise AnalysisError(f"cannot load indirect analysis result: {error}") from error
    verify_analysis_input(image, analysis, analysis.provider)
    digest = hashlib.sha256(data).hexdigest()
    if snapshot_sha256 is not None and digest != snapshot_sha256:
        raise AnalysisError("archived indirect analysis digest mismatch")
    return _validate(result, analysis, analysis_digest), digest
