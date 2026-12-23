# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded, paginated firmware evidence for the dashboard agent."""

import hashlib
import json
import re
from dataclasses import replace
from typing import Any, cast

from silicore_analysis import (
    correlate_mmio,
    discover_call_paths,
    discover_static_inputs_and_operations,
    import_provider_result,
)
from silicore_analysis.model import FirmwareAnalysis, MemoryReference
from silicore_dashboard.analysis import verify_analysis_input
from silicore_dashboard.analysis.indirect import indirect_references, reconstruction_json
from silicore_dashboard.firmware import FirmwareImage

from .contracts import JsonObject, JsonValue

_PROVIDER_ID = re.compile(r"[a-z][a-z0-9-]*")
_MAX_PAGE_BYTES = 48 * 1024


def _page_records(
    page: JsonObject, records: list[JsonObject], offset: int, limit: int
) -> JsonObject:
    items = cast(list[JsonValue], page["items"])
    if len(json.dumps(page, ensure_ascii=True).encode("ascii")) > _MAX_PAGE_BYTES:
        raise ValueError("firmware evidence metadata exceeds the 48 KiB page limit")
    for record in records[offset : offset + limit]:
        items.append(record)
        page["next_offset"] = offset + len(items) if offset + len(items) < len(records) else None
        if len(json.dumps(page, ensure_ascii=True).encode("ascii")) > _MAX_PAGE_BYTES:
            items.pop()
            if not items:
                raise ValueError("one firmware evidence record exceeds the 48 KiB page limit")
            page["next_offset"] = offset + len(items)
            break
    return page


def load_firmware_analysis(image: FirmwareImage, provider: str) -> tuple[FirmwareAnalysis, str]:
    """Load a provider result contained within the selected image's analysis directory."""
    return _load_firmware_result(image, provider, f"{provider}-v1.json")


def load_archived_firmware_analysis(
    image: FirmwareImage, provider: str, expected_digest: str
) -> tuple[FirmwareAnalysis, str]:
    """Load a content-addressed historical provider result."""
    if (
        re.fullmatch(r"[a-z][a-z0-9-]*", provider) is None
        or re.fullmatch(r"[0-9a-f]{64}", expected_digest) is None
    ):
        raise ValueError("invalid archived firmware analysis identity")
    analysis, digest = _load_firmware_result(
        image, provider, f"{provider}-snapshot-{expected_digest}.json"
    )
    if digest != expected_digest:
        raise ValueError("archived firmware analysis digest mismatch")
    return analysis, digest


def load_cfg_results(
    image: FirmwareImage, provider: str
) -> tuple[tuple[FirmwareAnalysis, str], ...]:
    """Load verified, content-addressed CFG contributions for an image."""
    if _PROVIDER_ID.fullmatch(provider) is None:
        raise ValueError("invalid analysis provider identifier")
    root = image.directory / "analysis"
    if root.is_symlink():
        raise ValueError("analysis directory must not be a symbolic link")
    if not root.exists():
        return ()
    results = []
    for path in sorted(root.glob(f"{provider}-cfg-*.json")):
        match = re.fullmatch(rf"{re.escape(provider)}-cfg-([0-9a-f]{{64}})\.json", path.name)
        if match is None or path.is_symlink():
            raise ValueError("invalid CFG result filename or symbolic link")
        analysis, digest = _load_firmware_result(image, provider, path.name)
        if digest != match.group(1):
            raise ValueError("CFG result digest does not match its filename")
        results.append((analysis, digest))
    return tuple(results)


def _load_firmware_result(
    image: FirmwareImage, provider: str, filename: str
) -> tuple[FirmwareAnalysis, str]:
    if _PROVIDER_ID.fullmatch(provider) is None:
        raise ValueError("invalid analysis provider identifier")
    try:
        image_root = image.directory.resolve(strict=True)
        root = (image.directory / "analysis").resolve(strict=True)
        root.relative_to(image_root)
        path = (root / filename).resolve(strict=True)
        path.relative_to(root)
        data = path.read_bytes()
        document = json.loads(data)
    except (OSError, UnicodeError, json.JSONDecodeError, RuntimeError) as error:
        raise ValueError(f"cannot load firmware analysis result: {error}") from error
    except ValueError as error:
        raise ValueError(
            "firmware analysis result must remain inside its image directory"
        ) from error
    analysis = discover_static_inputs_and_operations(import_provider_result(document))
    verify_analysis_input(image, analysis, provider)
    return analysis, hashlib.sha256(data).hexdigest()


def validate_svd_snapshot(value: object) -> tuple[dict[str, Any], str]:
    """Validate a server correlation snapshot and its canonical digest."""
    if (
        not isinstance(value, dict)
        or isinstance(value.get("schema_version"), bool)
        or value.get("schema_version") != 1
        or not isinstance(value.get("device"), dict)
        or not isinstance(value.get("sha256"), str)
    ):
        raise ValueError("invalid SVD correlation snapshot")
    device = value["device"]
    encoded = json.dumps(device, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )
    digest = hashlib.sha256(encoded).hexdigest()
    if value["sha256"] != digest:
        raise ValueError("SVD correlation snapshot digest mismatch")
    return device, digest


def firmware_evidence_page(
    analysis: FirmwareAnalysis,
    result_digest: str,
    view: str,
    offset: int,
    limit: int,
    expected_snapshot: str | None,
    svd_response: object,
    indirect: JsonObject | None = None,
    indirect_digest: str | None = None,
) -> JsonObject:
    """Return one complete page, bound to the exact analysis and SVD snapshots."""
    if (indirect is None) != (indirect_digest is None):
        raise ValueError("indirect evidence and its digest must be supplied together")
    if indirect is not None and view in ("input_sources", "sensitive_operations", "call_paths"):
        raise ValueError("indirect reconstruction is not part of input or operation discovery")
    reconstructed = indirect_references(indirect) if indirect is not None else ()
    records: list[JsonObject] = []
    svd_digest: str | None = None
    device_name: str | None = None
    matched_count: int | None = None
    unmatched_count: int | None = None
    call_scan: JsonObject | None = None
    if view == "input_sources":
        function_names = {function.start: function.name for function in analysis.functions}
        records = [
            {
                "kind": source.kind,
                "function": function_names.get(source.function_address),
                "function_address": source.function_address,
                "instruction_address": source.instruction_address,
                "target_name": source.target_name,
                "target_address": source.target_address,
            }
            for source in analysis.input_sources
        ]
    elif view == "sensitive_operations":
        function_names = {function.start: function.name for function in analysis.functions}
        records = [
            {
                "kind": operation.kind,
                "function": function_names.get(operation.function_address),
                "function_address": operation.function_address,
                "instruction_address": operation.instruction_address,
                "target_name": operation.target_name,
                "target_address": operation.target_address,
                "reference_kind": operation.reference_kind,
            }
            for operation in analysis.sensitive_operations
        ]
    elif view == "call_paths":
        scan = discover_call_paths(analysis)
        records = [
            {
                "source": {
                    "kind": path.source.kind,
                    "function_address": path.source.function_address,
                    "instruction_address": path.source.instruction_address,
                    "target_name": path.source.target_name,
                    "target_address": path.source.target_address,
                },
                "sink": {
                    "kind": path.sink.kind,
                    "function_address": path.sink.function_address,
                    "instruction_address": path.sink.instruction_address,
                    "target_name": path.sink.target_name,
                    "target_address": path.sink.target_address,
                    "reference_kind": path.sink.reference_kind,
                },
                "function_addresses": list(path.function_addresses),
                "callsite_addresses": list(path.callsite_addresses),
                "dependency": path.dependency,
                "limitations": list(path.limitations),
            }
            for path in scan.paths
        ]
        call_scan = {
            "functions_total": scan.functions_total,
            "calls_total": scan.calls_total,
            "states_examined": scan.states_examined,
            "unmapped_call_count": scan.unmapped_count,
            "unmapped_call_samples": [
                {
                    "function_address": item.function_address,
                    "instruction_address": item.instruction_address,
                    "target_address": item.target_address,
                }
                for item in scan.unmapped_samples
            ],
            "cyclic_edges": scan.cyclic_edges,
            "truncation_reasons": list(scan.truncation_reasons),
        }
    elif view == "references":
        for function in analysis.functions:
            for reference in function.memory_references:
                records.append(
                    {
                        "function": function.name,
                        "function_address": function.start,
                        "instruction_address": reference.source,
                        "address": reference.target,
                        "reference_kind": reference.kind,
                    }
                )
        function_names = {function.start: function.name for function in analysis.functions}
        for item in reconstructed:
            records.append(
                {
                    "function": function_names[item.function_address],
                    "function_address": item.function_address,
                    "instruction_address": item.instruction_address,
                    "address": item.address,
                    "reference_kind": item.operation,
                    "reconstruction": reconstruction_json(item),
                }
            )
    else:
        device, svd_digest = validate_svd_snapshot(svd_response)
        profile = correlate_mmio(analysis, device, reconstructed)
        device_name = profile.svd_device
        matched_count = sum(len(function.accesses) for function in profile.functions)
        unmatched_count = len(profile.unmatched_references)
        if view == "peripherals":
            grouped: dict[str, dict[str, Any]] = {}
            for profile_function in profile.functions:
                for activity in profile_function.peripheral_activity:
                    summary = grouped.setdefault(
                        activity.peripheral_name, {"functions": 0, "matches": 0}
                    )
                    summary["functions"] += 1
                    summary["matches"] += (
                        activity.read_count
                        + activity.write_count
                        + activity.read_write_count
                        + activity.unknown_count
                    )
            records = [{"peripheral": name, **grouped[name]} for name in sorted(grouped)]
        elif view == "matches":
            for profile_function in profile.functions:
                for access in profile_function.accesses:
                    records.append(
                        {
                            "function": profile_function.function_name,
                            "function_address": profile_function.function_start,
                            "instruction_address": access.instruction_address,
                            "address": access.address,
                            "operation": access.operation,
                            "reference_kind": access.reference_kind,
                            "peripheral": access.peripheral_name,
                            "register": access.register_name,
                            "register_address": access.register_address,
                            "register_offset": access.register_offset,
                            "confidence": access.confidence,
                            "evidence": list(access.evidence),
                            **(
                                {"reconstruction": reconstruction_json(access.reconstruction)}
                                if access.reconstruction is not None
                                else {}
                            ),
                            "field_candidates": [
                                {
                                    "name": field.name,
                                    "bit_offset": field.bit_offset,
                                    "bit_width": field.bit_width,
                                    "access": field.access,
                                }
                                for field in access.field_candidates
                            ],
                        }
                    )
        elif view == "unmatched":
            records = [
                {
                    "function": item.function_name,
                    "function_address": item.function_start,
                    "instruction_address": item.instruction_address,
                    "address": item.address,
                    "reference_kind": item.reference_kind,
                    "reason": item.reason,
                    **(
                        {"reconstruction": reconstruction_json(item.reconstruction)}
                        if item.reconstruction is not None
                        else {}
                    ),
                }
                for item in profile.unmatched_references
            ]
        else:
            raise ValueError("unknown firmware evidence view")
    snapshot_input = f"{result_digest}:{svd_digest}:{view}"
    if view == "call_paths":
        snapshot_input += ":static-call-connectivity-v1"
    if indirect_digest is not None:
        snapshot_input += f":{indirect_digest}"
    snapshot = hashlib.sha256(snapshot_input.encode("ascii")).hexdigest()
    if offset and expected_snapshot is None:
        raise ValueError("subsequent evidence pages require the previous snapshot token")
    if expected_snapshot is not None and snapshot != expected_snapshot:
        raise ValueError("firmware evidence changed; restart pagination")
    items: list[JsonValue] = []
    note = (
        "Static provider references and SVD mappings are not proof of runtime access; "
        "field candidates do not prove field-level accesses. Verify that the loaded SVD "
        "matches the analyzed firmware. The analysis input digest was verified against "
        "the current image."
    )
    if view in ("input_sources", "sensitive_operations"):
        note = (
            "Static input-source and sensitive-operation candidates use a bounded exact-name "
            "catalog plus provider memory references. They do not prove execution, attacker "
            "control, data flow, or vulnerability; uncatalogued and ambiguous names are omitted."
        )
    elif view == "call_paths":
        note = (
            "Call-graph candidates show static co-location or provider-resolved call "
            "connectivity only, not call order, execution, data dependency, attacker "
            "control or vulnerability. Unexported and indirect targets may be missing."
        )
    page: JsonObject = {
        "image_id": analysis.image_id,
        "provider": analysis.provider,
        "analysis_input_sha256": analysis.sha256,
        "analysis_result_sha256": result_digest,
        "svd_device": device_name,
        "svd_sha256": svd_digest,
        "matched_count": matched_count,
        "unmatched_count": unmatched_count,
        "view": view,
        "snapshot": snapshot,
        "offset": offset,
        "total": len(records),
        "items": items,
        "next_offset": None,
        "note": note,
    }
    if call_scan is not None:
        page["call_graph_scan"] = call_scan
    if analysis.limitations:
        page["analysis_limitations"] = list(analysis.limitations)
    if indirect is not None:
        page["indirect_result_sha256"] = indirect_digest
        page["indirect_scan"] = {
            "functions_total": indirect["functions_total"],
            "functions_scanned": indirect["functions_scanned"],
            "calls_examined": indirect["calls_examined"],
            "unresolved_expressions": indirect["unresolved_expressions"],
            "outside_body_operations": indirect["outside_body_operations"],
            "failure_count": len(cast(list[JsonValue], indirect["failures"])),
            "truncation_reason": indirect["truncation_reason"],
        }
        page["note"] = (
            "Direct and reconstructed records are static observations, not proof of runtime "
            "access; overlapping observations and call contexts can be counted separately. "
            "Reconstruction assumes snapshot values and call arguments. SVD field candidates "
            "do not prove field-level accesses; verify the SVD matches the firmware. "
            "The bounded scan may omit unresolved expressions and indirect calls."
        )
    return _page_records(page, records, offset, limit)


def firmware_indirect_page(
    analysis: FirmwareAnalysis,
    result_digest: str,
    indirect: JsonObject,
    indirect_digest: str,
    view: str,
    offset: int,
    limit: int,
    expected_snapshot: str | None,
    svd_response: object,
) -> JsonObject:
    """Return one page of reconstructed candidates or their SVD correlations."""
    references = cast(list[JsonObject], indirect["references"])
    records: list[JsonObject]
    device_name: str | None = None
    svd_digest: str | None = None
    if view == "indirect_references":
        records = references
    elif view == "indirect_failures":
        records = cast(list[JsonObject], indirect["failures"])
    elif view == "indirect_matches":
        device, svd_digest = validate_svd_snapshot(svd_response)
        by_reference: dict[tuple[int, int, int, str], list[JsonObject]] = {}
        by_function: dict[int, list[MemoryReference]] = {}
        for item in references:
            function_address = cast(int, item["function_address"])
            instruction = cast(int, item["instruction_address"])
            address = cast(int, item["address"])
            operation = cast(str, item["operation"])
            key = (function_address, instruction, address, operation)
            if key not in by_reference:
                by_reference[key] = []
                by_function.setdefault(function_address, []).append(
                    MemoryReference(instruction, address, operation)
                )
            by_reference[key].append(item)
        reconstructed = replace(
            analysis,
            functions=tuple(
                replace(
                    function,
                    memory_references=tuple(by_function.get(function.start, ())),
                )
                for function in analysis.functions
            ),
        )
        profile = correlate_mmio(reconstructed, device)
        device_name = profile.svd_device
        records = []
        for function in profile.functions:
            for access in function.accesses:
                key = (
                    function.function_start,
                    access.instruction_address,
                    access.address,
                    access.operation,
                )
                for evidence in by_reference[key]:
                    records.append(
                        {
                            **evidence,
                            "peripheral": access.peripheral_name,
                            "register": access.register_name,
                            "register_address": access.register_address,
                            "register_offset": access.register_offset,
                            "mapping_confidence": access.confidence,
                            "mapping_evidence": list[JsonValue](access.evidence),
                        }
                    )
    else:
        raise ValueError("unknown indirect firmware evidence view")
    snapshot = hashlib.sha256(
        f"{result_digest}:{indirect_digest}:{svd_digest}:{view}".encode("ascii")
    ).hexdigest()
    if offset and expected_snapshot is None:
        raise ValueError("subsequent evidence pages require the previous snapshot token")
    if expected_snapshot is not None and snapshot != expected_snapshot:
        raise ValueError("firmware evidence changed; restart pagination")
    page: JsonObject = {
        "image_id": analysis.image_id,
        "provider": analysis.provider,
        "analysis_input_sha256": analysis.sha256,
        "analysis_result_sha256": result_digest,
        "indirect_result_sha256": indirect_digest,
        "svd_device": device_name,
        "svd_sha256": svd_digest,
        "functions_total": indirect["functions_total"],
        "functions_scanned": indirect["functions_scanned"],
        "calls_examined": indirect["calls_examined"],
        "unresolved_expressions": indirect["unresolved_expressions"],
        "outside_body_operations": indirect["outside_body_operations"],
        "failure_count": len(cast(list[JsonObject], indirect["failures"])),
        "truncation_reason": indirect["truncation_reason"],
        "view": view,
        "snapshot": snapshot,
        "offset": offset,
        "total": len(records),
        "items": [],
        "next_offset": None,
        "note": (
            "Static candidates assume the recorded snapshot values and call arguments; "
            "control-flow reachability, runtime memory values and actual access are not proven. "
            "SVD mapping confidence describes address matching only, not runtime execution. "
            "The bounded scan may omit unresolved expressions and indirect calls."
        ),
    }
    if analysis.limitations:
        page["analysis_limitations"] = list(analysis.limitations)
    return _page_records(page, records, offset, limit)
