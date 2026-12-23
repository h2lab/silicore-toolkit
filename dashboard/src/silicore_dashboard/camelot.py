# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Camelot project artifact correlation for dashboard investigations."""

import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import os

from pyGdbToolkit.shared.rtos import matches_project_pattern
from pyGdbToolkit.shared.rtos.camelot import KCONFIG_PATTERN, PRIVATE_BUILD
from silicore_analysis.camelot import compare_exchange_to_build

from .firmware import FirmwareWorkspace
from .llm.camelot_evidence import load_exchange_area
from .llm.contracts import JsonObject
from .llm.firmware_evidence import load_firmware_analysis
from .project_firmware import current_project_firmware_link
from .projects import SavedProject

_MAX_BUILD_FILE_BYTES = 4 * 1024 * 1024
_LAYOUT = f"{PRIVATE_BUILD}/layout.json"


def _read_artifact(project: SavedProject, pattern: str) -> tuple[JsonObject, object]:
    artifacts = project.snapshot.get("artifacts")
    root = project.snapshot.get("local_root")
    if not isinstance(artifacts, list) or not isinstance(root, str):
        raise ValueError("project artifact metadata is unavailable")
    matches = []
    for item in artifacts:
        if not isinstance(item, dict):
            raise ValueError("invalid project artifact metadata")
        candidate = item.get("path")
        if not isinstance(candidate, str):
            raise ValueError("invalid project artifact path")
        if matches_project_pattern(candidate, pattern):
            matches.append(item)
    if len(matches) != 1:
        raise ValueError(f"project must record exactly one build artifact matching {pattern}")
    item = matches[0]
    path, size, digest = item.get("path"), item.get("size"), item.get("sha256")
    if (
        not isinstance(path, str)
        or type(size) is not int
        or not 0 < size <= _MAX_BUILD_FILE_BYTES
        or not isinstance(digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
    ):
        raise ValueError("invalid or oversized project build artifact metadata")
    relative = PurePosixPath(path)
    if (
        relative.is_absolute()
        or not relative.parts
        or relative.as_posix() != path
        or "\\" in path
        or any(part in ("", ".", "..") for part in relative.parts)
    ):
        raise ValueError("invalid project build artifact path")
    try:
        base = Path(root).resolve(strict=True)
        artifact = base.joinpath(*relative.parts)
        artifact.resolve(strict=True).relative_to(base)
        if any(
            base.joinpath(*relative.parts[:index]).is_symlink()
            for index in range(1, len(relative.parts) + 1)
        ):
            raise ValueError("project build artifact path contains a symbolic link")
        with artifact.open("rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("project build artifact is not a regular file")
            data = stream.read(_MAX_BUILD_FILE_BYTES + 1)
    except (OSError, RuntimeError) as error:
        raise ValueError(f"cannot read project build artifact {path}: {error}") from error
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"project build artifact changed since transfer: {path}")
    try:
        content = json.loads(data)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid project build JSON: {path}") from error
    return {"path": path, "sha256": digest}, content


def project_camelot_exchange(project: SavedProject, link_id: int, task: str) -> JsonObject:
    """Compare a linked application ELF with selected Camelot build artifacts.

    Parameters
    ----------
    project : SavedProject
        Named project whose transferred artifacts are revalidated.
    link_id : int
        Explicit current application ELF and analysis association.
    task : str
        Caller-selected exact task name in the layout.

    Returns
    -------
    JsonObject
        Independent comparisons and artifact provenance, without a security verdict.

    Raises
    ------
    ValueError
        If the link, artifact, task selection or build metadata cannot be verified.
    """
    if project.snapshot.get("rtos") != "camelot":
        raise ValueError("selected project is not recorded as Camelot")
    link = current_project_firmware_link(project, link_id, require_analysis=True)
    if link.get("kind") != "application":
        raise ValueError("select an application firmware link")
    image_id, provider = link.get("image_id"), link.get("provider")
    if not isinstance(image_id, str) or not isinstance(provider, str):
        raise ValueError("invalid project firmware link identity")
    image = FirmwareWorkspace(project.firmware).get_image(image_id)
    if image is None:
        raise ValueError("project firmware image is unavailable")
    analysis, analysis_digest = load_firmware_analysis(image, provider)
    if analysis_digest != link.get("analysis_sha256") or analysis.sha256 != link.get(
        "artifact_sha256"
    ):
        raise ValueError("project firmware analysis changed; reload the association")
    area = load_exchange_area(image, analysis)
    layout_artifact, layout = _read_artifact(project, _LAYOUT)
    config_artifact, config = _read_artifact(project, KCONFIG_PATTERN)
    comparison = compare_exchange_to_build(area, layout, config, task)
    if current_project_firmware_link(project, link_id, require_analysis=True) != link:
        raise ValueError("project firmware association changed during inspection")
    _read_artifact(project, _LAYOUT)
    _read_artifact(project, KCONFIG_PATTERN)
    return {
        "project": project.name,
        "link_id": link_id,
        "component": link["component"],
        "artifact_path": link["artifact_path"],
        "artifact_sha256": analysis.sha256,
        "image_id": image_id,
        "provider": provider,
        "analysis_sha256": analysis_digest,
        "layout_task": task,
        "layout_artifact": layout_artifact,
        "config_artifact": config_artifact,
        "exchange": {"start": area.start, "end": area.end, "size": area.end - area.start},
        "ram": {"start": comparison.ram_start, "end": comparison.ram_end},
        "configured_size": comparison.configured_size,
        "checks": {
            "starts_at_ram": comparison.starts_at_ram,
            "fits_in_ram": comparison.fits_in_ram,
            "matches_configured_size": comparison.matches_configured_size,
        },
        "limitation": (
            "The layout task was selected by the caller, not proven to be the linked component. "
            "Matching transferred artifacts do not establish common build provenance, final "
            "placement, live target identity, payload origin or attacker control."
        ),
    }
