# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Provider-neutral contracts and persistence for firmware analysis results."""

import json
from collections.abc import Sequence
from pathlib import Path
import re
from typing import Protocol, runtime_checkable
from uuid import uuid4

from ..firmware import FirmwareImage
from ..llm.contracts import JsonObject

_PROVIDER_ID = re.compile(r"[a-z][a-z0-9-]*")


class AnalysisError(RuntimeError):
    """A firmware analysis provider or result failed its contract."""


class AnalysisProvider(Protocol):
    """A local static-analysis implementation independent of its tool."""

    provider_id: str

    def analyze(self, image: FirmwareImage) -> JsonObject:
        """Analyze a local firmware image and return its versioned result.

        Parameters
        ----------
        image : FirmwareImage
            Validated image from the local firmware workspace.

        Returns
        -------
        JsonObject
            Provider result conforming to the versioned analysis contract.

        Raises
        ------
        AnalysisError
            If analysis fails or the provider cannot produce a valid result.
        """
        ...


@runtime_checkable
class AnalysisInteractionProvider(Protocol):
    """Optional provider operations for reverse-engineering from the dashboard."""

    def list_functions(
        self, image: FirmwareImage, filter_text: str = ""
    ) -> tuple[Sequence[JsonObject], bool]:
        """Return matching functions and whether the result was truncated."""
        ...

    def decompile(self, image: FirmwareImage, address: str) -> str:
        """Decompile the function starting at an address."""
        ...


def save_analysis_result(image: FirmwareImage, provider_id: str, result: JsonObject) -> Path:
    """Atomically persist a provider result alongside its firmware image.

    Parameters
    ----------
    image : FirmwareImage
        Image whose workspace directory receives the analysis result.
    provider_id : str
        Stable provider identifier used for the result filename.
    result : JsonObject
        Versioned provider result to serialize as UTF-8 JSON.

    Returns
    -------
    Path
        Path of the persisted result file.

    Raises
    ------
    AnalysisError
        If the provider identifier is invalid.
    OSError
        If the result cannot be written or atomically replaced.
    """
    if _PROVIDER_ID.fullmatch(provider_id) is None:
        raise AnalysisError(f"invalid analysis provider identifier: {provider_id!r}")
    analysis_directory = image.directory / "analysis"
    analysis_directory.mkdir(exist_ok=True)
    destination = analysis_directory / f"{provider_id}-v1.json"
    temporary = analysis_directory / f".{provider_id}-{uuid4().hex}.tmp"
    try:
        with temporary.open("x", encoding="utf-8") as output:
            json.dump(result, output, indent=2, ensure_ascii=False)
            output.write("\n")
        temporary.replace(destination)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise
    return destination
