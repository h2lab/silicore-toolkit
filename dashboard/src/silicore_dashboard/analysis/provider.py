# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Provider-neutral contracts and persistence for firmware analysis results."""

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Protocol, runtime_checkable
from uuid import uuid4

from silicore_analysis import (
    AnalysisImportError,
    FirmwareAnalysis,
    MemoryReference,
    import_provider_result,
)

from ..firmware import FirmwareError, FirmwareImage, firmware_input_identity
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
            Provider result conforming to the versioned analysis contract,
            including the canonical digest of the image input.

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


@runtime_checkable
class AnalysisIndirectProvider(Protocol):
    """Optional bounded reconstruction of indirect firmware references."""

    def resolve_indirect(self, image: FirmwareImage) -> JsonObject:
        """Return static reconstructed references and explicit scan limitations."""
        ...


@dataclass(frozen=True)
class StaticReferenceScan:
    """Bounded additional memory references and their explicit limitations."""

    references: tuple[tuple[int, MemoryReference], ...]
    limitations: tuple[str, ...]


@runtime_checkable
class AnalysisMemoryProvider(Protocol):
    """Optional local reconstruction of static memory references."""

    def resolve_memory_references(
        self, image: FirmwareImage, analysis: FirmwareAnalysis
    ) -> StaticReferenceScan:
        """Recover additional candidate memory references from a verified image."""
        ...


@runtime_checkable
class AnalysisPathProvider(AnalysisProvider, Protocol):
    """Optional bounded symbolic path exploration."""

    def explore_paths(
        self, image: FirmwareImage, operation: str, arguments: JsonObject
    ) -> JsonObject:
        """Explore local firmware paths with explicit initial assumptions."""
        ...


def verify_analysis_input(
    image: FirmwareImage, analysis: FirmwareAnalysis, provider_id: str | None = None
) -> None:
    """Verify that a provider result belongs to the current validated image.

    Parameters
    ----------
    image : FirmwareImage
        Image whose current input is checked.
    analysis : FirmwareAnalysis
        Normalized provider result.
    provider_id : str or None
        Expected provider identifier, when selected by the caller.

    Raises
    ------
    AnalysisError
        If the input identity or digest differs, or the image is invalid.
    OSError
        If the image cannot be read.
    """
    if analysis.image_id != image.image_id or (
        provider_id is not None and analysis.provider != provider_id
    ):
        raise AnalysisError("analysis result does not match the selected image and provider")
    try:
        digest, load_address = firmware_input_identity(image)
    except FirmwareError as error:
        raise AnalysisError(f"cannot verify firmware analysis input: {error}") from error
    if analysis.sha256 != digest:
        raise AnalysisError("analysis input digest does not match the current firmware image")
    if load_address is not None and analysis.program.image_base != load_address:
        raise AnalysisError(
            "analysis image base does not match the firmware load address; "
            "regenerate the analysis"
        )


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
        If the provider identifier or result is invalid, or the image has changed.
    OSError
        If the result cannot be written or atomically replaced.
    """
    return _save_analysis_result(image, provider_id, result, cfg=False)


def save_cfg_result(image: FirmwareImage, provider_id: str, result: JsonObject) -> Path:
    """Persist an immutable, content-addressed CFG contribution."""
    return _save_analysis_result(image, provider_id, result, cfg=True)


def _write_immutable_result(destination: Path, data: bytes) -> None:
    if destination.is_symlink():
        raise AnalysisError("immutable analysis result path must not be a symbolic link")
    if destination.exists():
        if destination.read_bytes() != data:
            raise AnalysisError("existing immutable analysis result does not match its digest")
        return
    temporary = destination.with_name(f".{uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as output:
            output.write(data)
        temporary.replace(destination)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise


def _save_analysis_result(
    image: FirmwareImage, provider_id: str, result: JsonObject, *, cfg: bool
) -> Path:
    if _PROVIDER_ID.fullmatch(provider_id) is None:
        raise AnalysisError(f"invalid analysis provider identifier: {provider_id!r}")
    try:
        analysis = import_provider_result(result)
    except AnalysisImportError as error:
        raise AnalysisError(f"invalid provider analysis result: {error}") from error
    verify_analysis_input(image, analysis, provider_id)
    analysis_directory = image.directory / "analysis"
    if analysis_directory.is_symlink():
        raise AnalysisError("analysis directory must not be a symbolic link")
    analysis_directory.mkdir(exist_ok=True)
    encoded = (json.dumps(result, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    if cfg:
        destination = analysis_directory / f"{provider_id}-cfg-{digest}.json"
        _write_immutable_result(destination, encoded)
        return destination
    else:
        snapshot = analysis_directory / f"{provider_id}-snapshot-{digest}.json"
        _write_immutable_result(snapshot, encoded)
        destination = analysis_directory / f"{provider_id}-v1.json"
    temporary = analysis_directory / f".{provider_id}-{uuid4().hex}.tmp"
    try:
        with temporary.open("xb") as output:
            output.write(encoded)
        temporary.replace(destination)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise
    return destination
