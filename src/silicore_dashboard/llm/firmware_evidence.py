# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded, paginated firmware evidence for the dashboard agent."""

import hashlib
import json
import re
from typing import Any

from silicore_analysis import correlate_mmio, import_provider_result
from silicore_analysis.model import FirmwareAnalysis
from silicore_dashboard.firmware import FirmwareImage

from .contracts import JsonObject, JsonValue

_PROVIDER_ID = re.compile(r"[a-z][a-z0-9-]*")
_MAX_PAGE_BYTES = 48 * 1024


def load_firmware_analysis(image: FirmwareImage, provider: str) -> tuple[FirmwareAnalysis, str]:
    """Load a provider result contained within the selected image's analysis directory."""
    if _PROVIDER_ID.fullmatch(provider) is None:
        raise ValueError("invalid analysis provider identifier")
    try:
        image_root = image.directory.resolve(strict=True)
        root = (image.directory / "analysis").resolve(strict=True)
        root.relative_to(image_root)
        path = (root / f"{provider}-v1.json").resolve(strict=True)
        path.relative_to(root)
        data = path.read_bytes()
        document = json.loads(data)
    except (OSError, UnicodeError, json.JSONDecodeError, RuntimeError) as error:
        raise ValueError(f"cannot load firmware analysis result: {error}") from error
    except ValueError as error:
        raise ValueError(
            "firmware analysis result must remain inside its image directory"
        ) from error
    analysis = import_provider_result(document)
    if analysis.image_id != image.image_id or analysis.provider != provider:
        raise ValueError("analysis result does not match the selected image and provider")
    return analysis, hashlib.sha256(data).hexdigest()


def _svd_snapshot(value: object) -> tuple[dict[str, Any], str]:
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
) -> JsonObject:
    """Return one complete page, bound to the exact analysis and SVD snapshots."""
    records: list[JsonObject] = []
    svd_digest: str | None = None
    device_name: str | None = None
    matched_count: int | None = None
    unmatched_count: int | None = None
    if view == "references":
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
    else:
        device, svd_digest = _svd_snapshot(svd_response)
        profile = correlate_mmio(analysis, device)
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
                }
                for item in profile.unmatched_references
            ]
        else:
            raise ValueError("unknown firmware evidence view")
    snapshot = hashlib.sha256(f"{result_digest}:{svd_digest}:{view}".encode("ascii")).hexdigest()
    if offset and expected_snapshot is None:
        raise ValueError("subsequent evidence pages require the previous snapshot token")
    if expected_snapshot is not None and snapshot != expected_snapshot:
        raise ValueError("firmware evidence changed; restart pagination")
    items: list[JsonValue] = []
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
        "note": (
            "Static provider references and SVD mappings are not proof of runtime access; "
            "field candidates do not prove field-level accesses. Verify that the loaded SVD "
            "matches the analyzed firmware. The provider input digest is not revalidated "
            "against the current image."
        ),
    }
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
