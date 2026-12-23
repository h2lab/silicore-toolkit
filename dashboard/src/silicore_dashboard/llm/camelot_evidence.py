# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Camelot evidence views for the dashboard agent."""

import hashlib
import io
import struct

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from silicore_analysis.camelot import ExchangeArea, exchange_area_from_elf
from silicore_analysis.model import FirmwareAnalysis
from silicore_dashboard.firmware import FirmwareImage

from .contracts import JsonObject
from .firmware_evidence import _page_records

_MAX_ELF_BYTES = 64 * 1024 * 1024


def load_exchange_area(image: FirmwareImage, analysis: FirmwareAnalysis) -> ExchangeArea:
    """Read exchange bounds from a snapshot verified against the analysis input digest."""
    artifacts = image.manifest["artifacts"]
    if len(artifacts) != 1 or artifacts[0]["format"] != "elf":
        raise ValueError("Camelot exchange evidence requires one ELF firmware artifact")
    artifact = artifacts[0]
    if artifact["size"] > _MAX_ELF_BYTES:
        raise ValueError("ELF exceeds the Camelot exchange evidence size limit")
    root = image.directory.resolve(strict=True)
    path = root / artifact["path"]
    try:
        path.resolve(strict=True).relative_to(root)
        with path.open("rb") as stream:
            data = stream.read(_MAX_ELF_BYTES + 1)
    except (OSError, ValueError, RuntimeError) as error:
        raise ValueError(f"cannot read firmware ELF: {error}") from error
    if len(data) != artifact["size"] or hashlib.sha256(data).hexdigest() != analysis.sha256:
        raise ValueError("firmware ELF changed; request fresh evidence")
    try:
        return exchange_area_from_elf(ELFFile(io.BytesIO(data)))
    except (ELFError, struct.error, OverflowError) as error:
        raise ValueError(f"cannot inspect firmware ELF: {error}") from error


def camelot_exchange_page(
    image: FirmwareImage,
    analysis: FirmwareAnalysis,
    result_digest: str,
    offset: int,
    limit: int,
    expected_snapshot: str | None,
) -> JsonObject:
    """Return ELF-bound Camelot exchange metadata without asserting runtime placement."""
    area = load_exchange_area(image, analysis)
    snapshot = hashlib.sha256(
        f"{result_digest}:{analysis.sha256}:camelot_exchange".encode("ascii")
    ).hexdigest()
    if offset and expected_snapshot is None:
        raise ValueError("subsequent evidence pages require the previous snapshot token")
    if expected_snapshot is not None and snapshot != expected_snapshot:
        raise ValueError("firmware evidence changed; restart pagination")
    record: JsonObject = {
        "start": area.start,
        "end": area.end,
        "size": area.end - area.start,
        "section": ".svcexchange",
        "start_symbol": "_s_svcexchange",
        "end_symbol": "_e_svcexchange",
    }
    page: JsonObject = {
        "image_id": analysis.image_id,
        "provider": analysis.provider,
        "analysis_input_sha256": analysis.sha256,
        "analysis_result_sha256": result_digest,
        "svd_device": None,
        "svd_sha256": None,
        "matched_count": None,
        "unmatched_count": None,
        "view": "camelot_exchange",
        "snapshot": snapshot,
        "offset": offset,
        "total": 1,
        "items": [],
        "next_offset": None,
        "note": (
            "The ELF section and linker symbols agree on these static bounds. This does not "
            "identify the OS, prove final placement or target contents, validate the build "
            "configuration or layout, or establish payload origin or attacker control."
        ),
    }
    return _page_records(page, [record], offset, limit)
