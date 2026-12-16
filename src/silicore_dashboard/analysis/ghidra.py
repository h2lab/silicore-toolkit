# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Ghidra Headless implementation of the dashboard analysis-provider contract."""

from dataclasses import dataclass
from hashlib import sha256
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
from tempfile import TemporaryDirectory

from jsonschema import Draft202012Validator, ValidationError

from ..firmware import FirmwareImage
from ..llm.contracts import JsonObject, JsonValue
from .provider import AnalysisError

_MINIMUM_GHIDRA_VERSION = (10, 0)
_GHIDRA_VERSION = re.compile(r"^\s*application\.version\s*=\s*(\d+)\.(\d+)")
_LANGUAGE_ID = re.compile(r"[A-Za-z0-9_.-]+:(?:LE|BE):[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+")
_MAX_HEADLESS_SECONDS = 900
_LOG_TAIL_SIZE = 8192
_SCHEMA_NAME = "firmware-analysis-v1.schema.json"
_SCRIPT_NAME = "ExportSilicoreAnalysis.java"


@dataclass(frozen=True)
class _Artifact:
    relative_path: str
    format: str
    size: int
    digest: str
    path: Path


@dataclass(frozen=True)
class _Segment:
    artifact: _Artifact
    start: int
    size: int
    file_offset: int
    digest: str


class GhidraProvider:
    """Run Ghidra Headless locally and export a Silicore-owned JSON result."""

    provider_id = "ghidra"

    def __init__(self, ghidra_home: Path, language_id: str | None = None) -> None:
        """Validate one Ghidra installation and retain optional raw-binary metadata.

        Parameters
        ----------
        ghidra_home : Path
            Root directory of an extracted Ghidra distribution.
        language_id : str or None
            Ghidra language ID used only for raw binary images whose ELF metadata
            cannot identify the processor and byte order.

        Raises
        ------
        AnalysisError
            If the installation is missing, incompatible, or the language ID is malformed.
        """
        self.ghidra_home = ghidra_home.expanduser().resolve()
        self.headless = self._validate_installation()
        if language_id is not None and _LANGUAGE_ID.fullmatch(language_id) is None:
            raise AnalysisError(f"invalid Ghidra language ID: {language_id!r}")
        self.language_id = language_id

    def _validate_installation(self) -> Path:
        launcher = self.ghidra_home / "support" / "analyzeHeadless"
        if os.name == "nt":
            launcher = launcher.with_suffix(".bat")
        properties = self.ghidra_home / "Ghidra" / "application.properties"
        if not launcher.is_file():
            raise AnalysisError(f"Ghidra Headless launcher not found: {launcher}")
        if os.name != "nt" and not os.access(launcher, os.X_OK):
            raise AnalysisError(f"Ghidra Headless launcher is not executable: {launcher}")
        try:
            properties_text = properties.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            raise AnalysisError(f"cannot read Ghidra version metadata: {properties}") from error
        version_match = _GHIDRA_VERSION.search(properties_text)
        if version_match is None:
            raise AnalysisError(f"Ghidra version metadata is missing or malformed: {properties}")
        version = tuple(int(part) for part in version_match.groups())
        if version < _MINIMUM_GHIDRA_VERSION:
            minimum = ".".join(str(part) for part in _MINIMUM_GHIDRA_VERSION)
            raise AnalysisError(f"Ghidra {minimum} or newer is required; found {version_match[0]}")
        script = Path(__file__).with_name("ghidra_scripts") / _SCRIPT_NAME
        if not script.is_file():
            raise AnalysisError(f"Silicore's Ghidra exporter script is missing: {script}")
        return launcher

    def analyze(self, image: FirmwareImage) -> JsonObject:
        """Analyze a validated ELF/BIN firmware image using Ghidra Headless.

        Parameters
        ----------
        image : FirmwareImage
            Firmware image returned by the local firmware workspace.

        Returns
        -------
        JsonObject
            Result conforming to the versioned Silicore static-analysis contract.

        Raises
        ------
        AnalysisError
            If image metadata is insufficient, Ghidra fails, or its export is invalid.
        """
        artifacts = self._load_artifacts(image)
        elf_artifacts = [artifact for artifact in artifacts.values() if artifact.format == "elf"]
        with TemporaryDirectory(prefix="silicore-ghidra-") as directory:
            temporary = Path(directory)
            load_address: int | None = None
            if elf_artifacts:
                if len(elf_artifacts) != 1 or len(artifacts) != 1:
                    raise AnalysisError("Ghidra analysis requires one unambiguous ELF artifact")
                artifact = elf_artifacts[0]
                import_path = temporary / "firmware.elf"
                self._copy_verified_range(
                    artifact.path, import_path, 0, artifact.size, artifact.digest
                )
                processor = None
                extra_segments: tuple[_Segment, ...] = ()
                input_digest = artifact.digest
            else:
                segments = self._load_segments(image, artifacts)
                if not segments:
                    raise AnalysisError("firmware image contains no readable binary segments")
                processor = self._language_for_image(image)
                primary, *remaining = segments
                load_address = primary.start
                import_path = temporary / "firmware.bin"
                self._copy_verified_range(
                    primary.artifact.path,
                    import_path,
                    primary.file_offset,
                    primary.size,
                    primary.digest,
                )
                extra_segments = tuple(remaining)
                input_digest = self._segments_digest(segments)

            output_path = temporary / "analysis.json"
            command = [
                str(self.headless),
                str(temporary),
                "silicore-firmware-analysis",
                "-import",
                str(import_path),
            ]
            if processor is not None:
                assert load_address is not None
                command.extend(
                    [
                        "-loader",
                        "Binary",
                        "-loader-baseAddr",
                        f"0x{load_address:x}",
                        "-processor",
                        processor,
                    ]
                )
            command.extend(
                [
                    "-analysisTimeoutPerFile",
                    str(_MAX_HEADLESS_SECONDS),
                    "-scriptPath",
                    str(Path(__file__).with_name("ghidra_scripts")),
                    "-postScript",
                    _SCRIPT_NAME,
                    str(output_path),
                    image.image_id,
                    input_digest,
                    str(len(extra_segments)),
                ]
            )
            for segment in extra_segments:
                command.extend(
                    [
                        str(segment.artifact.path),
                        f"0x{segment.start:x}",
                        str(segment.size),
                        str(segment.file_offset),
                        segment.digest,
                    ]
                )
            log_path = temporary / "ghidra.log"
            with log_path.open("w", encoding="utf-8") as log:
                try:
                    completed = subprocess.run(
                        command,
                        check=False,
                        stdin=subprocess.DEVNULL,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        timeout=_MAX_HEADLESS_SECONDS,
                        cwd=temporary,
                    )
                except subprocess.TimeoutExpired as error:
                    detail = self._log_tail(log_path)
                    raise AnalysisError(
                        f"Ghidra analysis exceeded {_MAX_HEADLESS_SECONDS} seconds. {detail}"
                    ) from error
                except OSError as error:
                    raise AnalysisError(f"could not start Ghidra Headless: {error}") from error
            if completed.returncode != 0:
                detail = self._log_tail(log_path)
                raise AnalysisError(
                    f"Ghidra Headless exited with status {completed.returncode}. {detail}"
                )
            result = self._read_result(output_path)
            return self._validate_result(result, image.image_id, input_digest)

    def _load_artifacts(self, image: FirmwareImage) -> dict[str, _Artifact]:
        values = image.manifest.get("artifacts")
        if not isinstance(values, list):
            raise AnalysisError("firmware manifest has no artifact list")
        root = image.directory.resolve()
        artifacts: dict[str, _Artifact] = {}
        for value in values:
            if not isinstance(value, dict):
                raise AnalysisError("firmware manifest contains an invalid artifact")
            relative = value.get("path")
            image_format = value.get("format")
            size = value.get("size")
            digest = value.get("sha256")
            if (
                not isinstance(relative, str)
                or not isinstance(image_format, str)
                or image_format not in {"elf", "bin"}
                or isinstance(size, bool)
                or not isinstance(size, int)
                or size <= 0
                or not isinstance(digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                or relative in artifacts
            ):
                raise AnalysisError("firmware manifest contains an invalid artifact")
            relative_path = PurePosixPath(relative)
            if (
                relative_path.is_absolute()
                or not relative_path.parts
                or relative_path.as_posix() != relative
                or "\\" in relative
                or any(part in {"", ".", ".."} for part in relative_path.parts)
            ):
                raise AnalysisError("firmware manifest contains an unsafe artifact path")
            path = root.joinpath(*relative_path.parts)
            try:
                resolved = path.resolve(strict=True)
                resolved.relative_to(root)
                file_stat = path.stat()
            except (OSError, ValueError) as error:
                raise AnalysisError(
                    f"firmware artifact is missing or outside its image: {relative}"
                ) from error
            if any(
                root.joinpath(*relative_path.parts[:index]).is_symlink()
                for index in range(1, len(relative_path.parts) + 1)
            ):
                raise AnalysisError(f"firmware artifact path contains a symlink: {relative}")
            if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_size != size:
                raise AnalysisError(f"firmware artifact size or type is invalid: {relative}")
            artifacts[relative] = _Artifact(relative, image_format, size, digest, path)
        return artifacts

    def _load_segments(
        self, image: FirmwareImage, artifacts: dict[str, _Artifact]
    ) -> list[_Segment]:
        regions = image.manifest.get("regions")
        if not isinstance(regions, list):
            raise AnalysisError("firmware manifest has no region list")
        segments: list[_Segment] = []
        for region in regions:
            if not isinstance(region, dict) or not isinstance(region.get("segments"), list):
                raise AnalysisError("firmware manifest contains an invalid region")
            for value in region["segments"]:
                if not isinstance(value, dict):
                    raise AnalysisError("firmware manifest contains an invalid segment")
                relative = value.get("path")
                start = value.get("start")
                size = value.get("size")
                offset = value.get("file_offset", 0)
                digest = value.get("sha256")
                artifact = artifacts.get(relative) if isinstance(relative, str) else None
                if (
                    artifact is None
                    or artifact.format != "bin"
                    or isinstance(start, bool)
                    or not isinstance(start, int)
                    or start < 0
                    or isinstance(size, bool)
                    or not isinstance(size, int)
                    or size <= 0
                    or isinstance(offset, bool)
                    or not isinstance(offset, int)
                    or offset < 0
                    or offset + size > artifact.size
                    or not isinstance(digest, str)
                    or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                ):
                    raise AnalysisError("firmware manifest contains an invalid binary segment")
                segments.append(_Segment(artifact, start, size, offset, digest))
        segments.sort(key=lambda segment: segment.start)
        for previous, current in zip(segments, segments[1:]):
            if previous.start + previous.size > current.start:
                raise AnalysisError("firmware image contains overlapping binary segments")
        return segments

    def _language_for_image(self, image: FirmwareImage) -> str:
        if self.language_id is not None:
            return self.language_id
        target = image.manifest.get("target")
        metadata_language = target.get("ghidra_language_id") if isinstance(target, dict) else None
        if isinstance(metadata_language, str) and _LANGUAGE_ID.fullmatch(metadata_language):
            return metadata_language
        architecture = target.get("architecture") if isinstance(target, dict) else None
        detail = f" (target architecture: {architecture})" if architecture else ""
        raise AnalysisError(
            "raw binary analysis requires a Ghidra language ID that specifies processor "
            f"and byte order; use --ghidra-language or provide target.ghidra_language_id{detail}"
        )

    @staticmethod
    def _copy_verified_range(
        source: Path, destination: Path, offset: int, size: int, expected_digest: str
    ) -> None:
        digest = sha256()
        remaining = size
        try:
            with source.open("rb") as input_file, destination.open("xb") as output_file:
                input_file.seek(offset)
                while remaining:
                    chunk = input_file.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise AnalysisError("firmware segment ended before its declared file range")
                    output_file.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
        except AnalysisError:
            destination.unlink(missing_ok=True)
            raise
        except OSError as error:
            destination.unlink(missing_ok=True)
            raise AnalysisError(f"cannot stage firmware data for Ghidra: {error}") from error
        if digest.hexdigest() != expected_digest:
            destination.unlink(missing_ok=True)
            raise AnalysisError("firmware segment digest does not match its manifest")

    @staticmethod
    def _segments_digest(segments: list[_Segment]) -> str:
        digest = sha256(b"silicore-firmware-segments-v1\0")
        for segment in segments:
            digest.update(segment.start.to_bytes(8, "big"))
            digest.update(segment.size.to_bytes(8, "big"))
            digest.update(bytes.fromhex(segment.digest))
        return digest.hexdigest()

    @staticmethod
    def _log_tail(path: Path) -> str:
        with path.open("rb") as source:
            source.seek(0, os.SEEK_END)
            length = source.tell()
            source.seek(max(0, length - _LOG_TAIL_SIZE))
            return source.read().decode("utf-8", errors="replace").strip()

    @staticmethod
    def _read_result(path: Path) -> object:
        try:
            with path.open("r", encoding="utf-8") as source:
                return json.load(source)
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise AnalysisError(f"Ghidra did not produce valid JSON output: {error}") from error

    @staticmethod
    def _validate_result(value: object, image_id: str, input_digest: str) -> JsonObject:
        if not isinstance(value, dict):
            raise AnalysisError("Ghidra export must be a JSON object")
        schema_path = Path(__file__).parents[1] / "schemas" / _SCHEMA_NAME
        try:
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise AnalysisError(f"cannot load the firmware-analysis schema: {error}") from error
        if not isinstance(schema, dict):
            raise AnalysisError("the firmware-analysis schema is malformed")
        try:
            Draft202012Validator(schema).validate(value)
        except ValidationError as error:
            raise AnalysisError(
                f"Ghidra export violates schema version 1: {error.message}"
            ) from error
        input_value = value.get("input")
        if (
            value.get("provider") != GhidraProvider.provider_id
            or not isinstance(input_value, dict)
            or input_value.get("image_id") != image_id
            or input_value.get("sha256") != input_digest
        ):
            raise AnalysisError("Ghidra export does not identify the analyzed firmware image")
        return GhidraProvider._json_object(value)

    @staticmethod
    def _json_object(value: dict[object, object]) -> JsonObject:
        result: JsonObject = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise AnalysisError("Ghidra export contains a non-string JSON key")
            result[key] = GhidraProvider._json_value(item)
        return result

    @staticmethod
    def _json_value(value: object) -> JsonValue:
        if value is None or isinstance(value, (bool, int, str)):
            return value
        if isinstance(value, float):
            if not math.isfinite(value):
                raise AnalysisError("Ghidra export contains a non-finite number")
            return value
        if isinstance(value, list):
            return [GhidraProvider._json_value(item) for item in value]
        if isinstance(value, dict):
            return GhidraProvider._json_object(value)
        raise AnalysisError("Ghidra export contains a value outside the JSON data model")
