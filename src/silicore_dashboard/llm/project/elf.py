# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded, read-only local analysis of the loaded project's transferred ELF executables."""

import hashlib
import io
from pathlib import Path
import struct

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from silicore_dashboard.audit import ProjectContext
from silicore_dashboard.llm.contracts import JsonObject, JsonValue

MAX_ELF_BYTES = 64 * 1024 * 1024
MAX_LISTED_EXECUTABLES = 16
_ANALYSIS_NOTE = (
    "Local analysis of the transferred build artifact; "
    "not evidence of what is running on the target."
)


class ElfError(ValueError):
    """An ELF analysis operation was refused or could not be completed."""


def _hex(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ElfError("malformed ELF numeric field")
    return f"0x{value:x}"


def _constant(value: object) -> str | int:
    """Return a decoded ELF constant name, or the raw integer when unknown."""
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    raise ElfError("malformed ELF constant")


class ElfInspector:
    """Analyze transferred project ELF executables locally, without target access.

    Artifact bytes are verified against the digests recorded when the project
    was loaded, so results always describe exactly the audited build artifacts.
    Results are data about the analyzed firmware image, never about the live
    target state.
    """

    def __init__(self, project: ProjectContext) -> None:
        """Bind the declared, transferred executables of one loaded project.

        Parameters
        ----------
        project : ProjectContext
            Local project snapshot bound to the conversation.

        Raises
        ------
        ElfError
            If the project declares no transferred executable.
        """
        declared = {
            path for component in project.description.components for path in component.executables
        }
        artifacts = {artifact.path: artifact for artifact in project.artifacts}
        self._root = Path(project.local_root)
        self._artifacts = {path: artifacts[path] for path in sorted(declared) if path in artifacts}
        if not self._artifacts:
            raise ElfError("the loaded project declares no transferred executable")
        self._cache: dict[str, ELFFile] = {}

    @property
    def executables(self) -> tuple[str, ...]:
        """Return the project-relative paths of the analyzable executables."""
        return tuple(self._artifacts)

    def execute(self, name: str, arguments: JsonObject) -> JsonObject:
        """Execute one validated ELF call and return bounded JSON data.

        Parameters
        ----------
        name : str
            Validated catalogue tool name, for example ``elf_inspect``.
        arguments : JsonObject
            Normalized tool arguments; unrelated keys are ignored.

        Returns
        -------
        JsonObject
            Bounded analysis results describing the selected build artifact.

        Raises
        ------
        ElfError
            If the selection is invalid, the artifact changed since the
            project was loaded, or the file cannot be analyzed.
        """
        elf, path = self._open(arguments.get("file"))
        try:
            if name == "elf_inspect":
                return self._inspect(elf, path)
            raise ElfError(f"unknown ELF operation: {name}")
        except ElfError:
            raise
        except (ELFError, struct.error, ValueError, OverflowError) as error:
            raise ElfError(f"cannot analyze {path}: {error}") from error

    def _select(self, file: JsonValue) -> str:
        available = ", ".join(self._artifacts)
        if file is None:
            if len(self._artifacts) == 1:
                return next(iter(self._artifacts))
            raise ElfError(f"several executables were transferred; set file to one of: {available}")
        if not isinstance(file, str) or file not in self._artifacts:
            raise ElfError(f"file must be one of the transferred executables: {available}")
        return file

    def _open(self, file: JsonValue) -> tuple[ELFFile, str]:
        path = self._select(file)
        cached = self._cache.get(path)
        if cached is not None:
            return cached, path
        artifact = self._artifacts[path]
        if artifact.size > MAX_ELF_BYTES:
            raise ElfError(f"ELF artifact {path} exceeds {MAX_ELF_BYTES} bytes")
        try:
            with (self._root / path).open("rb") as stream:
                data = stream.read(MAX_ELF_BYTES + 1)
        except OSError as error:
            raise ElfError(f"cannot read ELF artifact {path}: {error.strerror}") from error
        if len(data) != artifact.size or hashlib.sha256(data).hexdigest() != artifact.sha256:
            raise ElfError(
                f"ELF artifact {path} changed since the project was loaded; reload the project"
            )
        try:
            elf = ELFFile(io.BytesIO(data))
            elf.num_sections()
            elf.num_segments()
        except (ELFError, struct.error, ValueError, OverflowError) as error:
            raise ElfError(f"{path} is not a readable ELF file: {error}") from error
        self._cache[path] = elf
        return elf, path

    def _inspect(self, elf: ELFFile, path: str) -> JsonObject:
        artifact = self._artifacts[path]
        header = elf.header
        executables: list[JsonValue] = list(self._artifacts)
        return {
            "file": path,
            "size": artifact.size,
            "sha256": artifact.sha256,
            "class": f"ELF{elf.elfclass}",
            "byte_order": "little" if elf.little_endian else "big",
            "type": _constant(header["e_type"]),
            "machine": _constant(header["e_machine"]),
            "architecture": str(elf.get_machine_arch()),
            "entry_point": _hex(header["e_entry"]),
            "flags": _hex(header["e_flags"]),
            "section_count": int(elf.num_sections()),
            "segment_count": int(elf.num_segments()),
            "executables": executables[:MAX_LISTED_EXECUTABLES],
            "executables_truncated": len(executables) > MAX_LISTED_EXECUTABLES,
            "note": _ANALYSIS_NOTE,
        }
