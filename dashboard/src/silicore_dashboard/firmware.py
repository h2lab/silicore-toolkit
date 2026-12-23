# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Local firmware imports, acquisition artifacts and versioned manifests."""

import base64
import binascii
from collections.abc import Iterable, Mapping
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import stat
from tempfile import TemporaryDirectory
from typing import Any, BinaryIO, Protocol
from uuid import UUID, uuid4

import lief

FIRMWARE_MANIFEST_VERSION = 1
FIRMWARE_BLOCK_SIZE = 1024 * 1024
MAX_FIRMWARE_FILE_SIZE = 512 * 1024 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ELF_MACHINE_NAMES = {
    "I386": "386",
    "I860": "860",
    "I60": "960",
    "HEXAGON": "QDSP6",
}


class FirmwareError(ValueError):
    """A firmware image or transfer does not satisfy its versioned contract."""


class FirmwareRpcRequester(Protocol):
    """The JSON-RPC operation used to acquire target firmware blocks."""

    async def request(
        self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        """Send a request and return its result."""
        ...


@dataclass(frozen=True)
class FirmwareImage:
    """One validated local firmware workspace entry."""

    image_id: str
    directory: Path
    manifest: dict[str, Any]

    @property
    def manifest_path(self) -> Path:
        """Return the manifest file for this image."""
        return self.directory / "manifest.json"


@dataclass(frozen=True)
class DumpSegmentOrigin:
    """Verified address and content identity of a recorded target-dump segment."""

    image_id: str
    address: int
    sha256: str
    target: dict[str, Any]


def default_firmware_workspace() -> Path:
    """Return the user's persistent default firmware workspace."""
    return Path.home() / ".silicore-toolkit" / "firmware"


def _integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise FirmwareError(f"{label} must be a non-negative integer")
    return value


def _range_sha256(path: Path, offset: int, size: int) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        source.seek(offset)
        remaining = size
        while remaining:
            chunk = source.read(min(1024 * 1024, remaining))
            if not chunk:
                raise FirmwareError("ELF segment ended before its declared file range")
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.hexdigest()


def _copy_image(source: Path, destination: Path) -> tuple[int, str]:
    try:
        with source.open("rb") as input_file, destination.open("xb") as output_file:
            before = os.fstat(input_file.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise FirmwareError("firmware source must be a regular file")
            if before.st_size > MAX_FIRMWARE_FILE_SIZE:
                raise FirmwareError(
                    f"firmware image exceeds the {MAX_FIRMWARE_FILE_SIZE}-byte limit"
                )
            digest = hashlib.sha256()
            size = 0
            while chunk := input_file.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_FIRMWARE_FILE_SIZE:
                    raise FirmwareError(
                        f"firmware image exceeds the {MAX_FIRMWARE_FILE_SIZE}-byte limit"
                    )
                output_file.write(chunk)
                digest.update(chunk)
            after = os.fstat(input_file.fileno())
            if (
                size != before.st_size
                or after.st_size != before.st_size
                or after.st_mtime_ns != before.st_mtime_ns
            ):
                raise FirmwareError("firmware source changed while it was being imported")
            output_file.flush()
        return size, digest.hexdigest()
    except OSError:
        destination.unlink(missing_ok=True)
        raise
    except FirmwareError:
        destination.unlink(missing_ok=True)
        raise


def _loadable_segments(
    path: Path, artifact_path: str, artifact_size: int
) -> tuple[str, int, list[dict[str, Any]]]:
    try:
        with path.open("rb") as source:
            elf = lief.ELF.parse(source)
            if elf is None:
                raise FirmwareError("cannot import ELF image: not a readable ELF file")
            if (
                elf.header.numberof_segments != 0xFFFF
                and len(elf.segments) != elf.header.numberof_segments
            ):
                raise FirmwareError("ELF program header table could not be fully decoded")
            machine = elf.header.machine_type
            if isinstance(machine, lief.ELF.ARCH):
                name = machine.name
                if name.startswith("M") and len(name) > 1 and name[1].isdigit():
                    name = name[1:]
                architecture = f"EM_{_ELF_MACHINE_NAMES.get(name, name)}"
            else:
                architecture = str(machine)
            entrypoint = _integer(elf.header.entrypoint, "ELF entry point")
            regions: list[dict[str, Any]] = []
            for segment in elf.segments:
                if segment.type != lief.ELF.Segment.TYPE.LOAD:
                    continue
                offset = _integer(segment.file_offset, "ELF segment file offset")
                file_size = _integer(segment.physical_size, "ELF segment file size")
                memory_size = _integer(segment.virtual_size, "ELF segment memory size")
                virtual_address = _integer(segment.virtual_address, "ELF segment virtual address")
                physical_address = _integer(
                    segment.physical_address, "ELF segment physical address"
                )
                if file_size > memory_size or offset + file_size > artifact_size:
                    raise FirmwareError("ELF loadable segment has an invalid file or memory range")
                if virtual_address + file_size > 1 << 64 or physical_address + file_size > 1 << 64:
                    raise FirmwareError("ELF loadable segment exceeds the 64-bit address domain")
                if file_size == 0:
                    continue
                segment_record = {
                    "start": virtual_address,
                    "size": file_size,
                    "path": artifact_path,
                    "file_offset": offset,
                    "sha256": _range_sha256(path, offset, file_size),
                    "physical_address": physical_address,
                }
                regions.append(
                    {
                        "start": virtual_address,
                        "end": virtual_address + file_size,
                        "kind": "unknown",
                        "source": "elf",
                        "qualification": {
                            "status": "not-applicable",
                            "evidence": ["ELF PT_LOAD metadata; not evidence of target memory"],
                        },
                        "status": "imported",
                        "segments": [segment_record],
                        "unreadable": [],
                    }
                )
            return architecture, entrypoint, regions
    except FirmwareError:
        raise
    except (OSError, KeyError, TypeError, ValueError) as error:
        raise FirmwareError(f"cannot import ELF image: {error}") from error


def _manifest_file(path: Path, manifest: dict[str, Any]) -> None:
    temporary = path.with_suffix(".json.tmp")
    with temporary.open("x", encoding="utf-8") as output:
        json.dump(manifest, output, indent=2, ensure_ascii=False)
        output.write("\n")
    temporary.replace(path)


def _load_manifest(path: Path, image_id: str) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as source:
            manifest = json.load(source)
    except (OSError, UnicodeError, json.JSONDecodeError) as manifest_error:
        raise FirmwareError(
            f"cannot read firmware manifest {path}: {manifest_error}"
        ) from manifest_error
    if (
        not isinstance(manifest, dict)
        or isinstance(manifest.get("schema_version"), bool)
        or manifest.get("schema_version") != FIRMWARE_MANIFEST_VERSION
        or manifest.get("image_id") != image_id
        or not isinstance(manifest.get("artifacts"), list)
        or not isinstance(manifest.get("regions"), list)
        or not isinstance(manifest.get("target"), dict)
    ):
        raise FirmwareError(f"firmware manifest is malformed or unsupported: {path}")

    image_directory = path.parent.resolve()
    artifacts: dict[str, tuple[Path, int]] = {}
    for artifact in manifest["artifacts"]:
        if not isinstance(artifact, dict):
            raise FirmwareError(f"firmware manifest contains a malformed artifact: {path}")
        artifact_name = artifact.get("path")
        artifact_size = _integer(artifact.get("size"), "artifact size")
        artifact_digest = artifact.get("sha256")
        artifact_format = artifact.get("format")
        if (
            not isinstance(artifact_name, str)
            or not isinstance(artifact_format, str)
            or artifact_format not in {"elf", "bin"}
            or artifact_size == 0
            or artifact_size > MAX_FIRMWARE_FILE_SIZE
            or not isinstance(artifact_digest, str)
            or _SHA256.fullmatch(artifact_digest) is None
            or artifact_name in artifacts
        ):
            raise FirmwareError(f"firmware manifest contains an invalid artifact: {path}")
        relative_path = PurePosixPath(artifact_name)
        if (
            relative_path.is_absolute()
            or not relative_path.parts
            or relative_path.as_posix() != artifact_name
            or "\\" in artifact_name
            or any(part in {"", ".", ".."} for part in relative_path.parts)
        ):
            raise FirmwareError(f"firmware manifest contains an unsafe artifact path: {path}")
        artifact_path = image_directory.joinpath(*relative_path.parts)
        try:
            resolved_path = artifact_path.resolve(strict=True)
            resolved_path.relative_to(image_directory)
        except (OSError, ValueError) as path_error:
            raise FirmwareError(
                f"firmware artifact is missing or outside its image: {path}"
            ) from path_error
        if any(
            image_directory.joinpath(*relative_path.parts[:index]).is_symlink()
            for index in range(1, len(relative_path.parts) + 1)
        ):
            raise FirmwareError(f"firmware manifest contains a symlink artifact: {path}")
        try:
            artifact_stat = artifact_path.stat()
        except OSError as stat_error:
            raise FirmwareError(f"cannot inspect firmware artifact: {path}") from stat_error
        if not stat.S_ISREG(artifact_stat.st_mode) or artifact_stat.st_size != artifact_size:
            raise FirmwareError(
                f"firmware artifact size or type does not match its manifest: {path}"
            )
        if _range_sha256(artifact_path, 0, artifact_size) != artifact_digest:
            raise FirmwareError(f"firmware artifact digest does not match its manifest: {path}")
        artifacts[artifact_name] = (artifact_path, artifact_size)

    for region in manifest["regions"]:
        if not isinstance(region, dict):
            raise FirmwareError(f"firmware manifest contains a malformed region: {path}")
        start = _integer(region.get("start"), "region start")
        end = _integer(region.get("end"), "region end")
        segments = region.get("segments")
        unreadable = region.get("unreadable")
        if (
            start >= end
            or end > 1 << 64
            or not isinstance(segments, list)
            or not isinstance(unreadable, list)
        ):
            raise FirmwareError(f"firmware manifest contains an invalid region: {path}")
        for segment in segments:
            if not isinstance(segment, dict):
                raise FirmwareError(f"firmware manifest contains a malformed segment: {path}")
            segment_start = _integer(segment.get("start"), "segment start")
            segment_size = _integer(segment.get("size"), "segment size")
            segment_path = segment.get("path")
            file_offset = _integer(segment.get("file_offset", 0), "segment file offset")
            segment_digest = segment.get("sha256")
            artifact = artifacts.get(segment_path) if isinstance(segment_path, str) else None
            if (
                segment_size == 0
                or segment_start < start
                or segment_start + segment_size > end
                or artifact is None
                or file_offset + segment_size > artifact[1]
                or not isinstance(segment_digest, str)
                or _SHA256.fullmatch(segment_digest) is None
                or _range_sha256(artifact[0], file_offset, segment_size) != segment_digest
            ):
                raise FirmwareError(f"firmware manifest contains an invalid segment: {path}")
        for block in unreadable:
            if not isinstance(block, dict):
                raise FirmwareError(
                    f"firmware manifest contains a malformed unreadable block: {path}"
                )
            block_start = _integer(block.get("start"), "unreadable block start")
            block_size = _integer(block.get("size"), "unreadable block size")
            error = block.get("error")
            if (
                block_size == 0
                or block_start < start
                or block_start + block_size > end
                or not isinstance(error, str)
                or not error.strip()
            ):
                raise FirmwareError(
                    f"firmware manifest contains an invalid unreadable block: {path}"
                )
    return manifest


def firmware_segments_digest(segments: Iterable[tuple[int, int, str]]) -> str:
    """Hash ordered load addresses, sizes and content digests for a binary image.

    Parameters
    ----------
    segments : Iterable[tuple[int, int, str]]
        Segment starts, sizes and lowercase content SHA-256 digests.

    Returns
    -------
    str
        Canonical hexadecimal SHA-256 digest.

    Raises
    ------
    FirmwareError
        If the image has no valid non-overlapping segments.
    """
    ordered = list(segments)
    if not ordered:
        raise FirmwareError("firmware image contains no readable binary segments")
    for start, size, content_digest in ordered:
        if (
            isinstance(start, bool)
            or not isinstance(start, int)
            or isinstance(size, bool)
            or not isinstance(size, int)
            or start < 0
            or size <= 0
            or size >= 1 << 64
            or start + size > 1 << 64
            or not isinstance(content_digest, str)
            or _SHA256.fullmatch(content_digest) is None
        ):
            raise FirmwareError("firmware image contains invalid binary segments")
    ordered.sort(key=lambda segment: segment[0])
    digest = hashlib.sha256(b"silicore-firmware-segments-v1\0")
    previous_end = 0
    for start, size, content_digest in ordered:
        if start < previous_end:
            raise FirmwareError("firmware image contains overlapping binary segments")
        digest.update(start.to_bytes(8, "big"))
        digest.update(size.to_bytes(8, "big"))
        digest.update(bytes.fromhex(content_digest))
        previous_end = start + size
    return digest.hexdigest()


def firmware_input_identity(image: FirmwareImage) -> tuple[str, int | None]:
    """Revalidate an image and compute its analysis digest and binary load address.

    Parameters
    ----------
    image : FirmwareImage
        Image whose current manifest and artifact bytes are validated.

    Returns
    -------
    tuple[str, int or None]
        ELF artifact SHA-256 and no address, or the canonical binary-segment
        digest and the first segment's load address.

    Raises
    ------
    FirmwareError
        If the image or its analyzed inputs are invalid or ambiguous.
    OSError
        If the image cannot be read.
    """
    manifest = _load_manifest(image.manifest_path, image.image_id)
    artifacts = manifest["artifacts"]
    elf_artifacts = [artifact for artifact in artifacts if artifact["format"] == "elf"]
    if elf_artifacts:
        if len(elf_artifacts) != 1 or len(artifacts) != 1:
            raise FirmwareError("firmware analysis requires one unambiguous ELF artifact")
        artifact_digest = elf_artifacts[0]["sha256"]
        if not isinstance(artifact_digest, str):
            raise FirmwareError("ELF artifact digest is invalid")
        return artifact_digest, None
    binaries = {artifact["path"] for artifact in artifacts if artifact["format"] == "bin"}
    segments: list[tuple[int, int, str]] = []
    for region in manifest["regions"]:
        for segment in region["segments"]:
            if segment["path"] not in binaries:
                raise FirmwareError("firmware image contains a non-binary segment")
            segments.append((segment["start"], segment["size"], segment["sha256"]))
    digest = firmware_segments_digest(segments)
    return digest, min(start for start, _, _ in segments)


def firmware_input_digest(image: FirmwareImage) -> str:
    """Return the validated version-1 analysis input digest.

    Parameters
    ----------
    image : FirmwareImage
        Image whose current manifest and artifact bytes are validated.

    Returns
    -------
    str
        ELF artifact SHA-256, or the canonical binary-segment digest.

    Raises
    ------
    FirmwareError
        If the image or its analyzed inputs are invalid or ambiguous.
    OSError
        If the image cannot be read.
    """
    digest, _ = firmware_input_identity(image)
    return digest


def recorded_dump_segment_origin(source: Path) -> DumpSegmentOrigin:
    """Recover a segment address from its validated target-dump manifest.

    Raises
    ------
    FirmwareError
        If the selected file has no unique complete recorded dump segment.
    OSError
        If the selected file or manifest cannot be inspected.
    """
    source = source.expanduser().resolve(strict=True)
    if not source.is_file():
        raise FirmwareError(f"Firmware image is not a file: {source}")
    image_directory = source.parent.parent
    try:
        image_id = str(UUID(image_directory.name))
    except ValueError as error:
        raise FirmwareError("BIN load address is unknown; provide --address ADDRESS") from error
    if image_id != image_directory.name:
        raise FirmwareError("BIN load address is unknown; provide --address ADDRESS")
    image = FirmwareWorkspace(image_directory.parent).get_image(image_id)
    origin = image.manifest.get("origin") if image is not None else None
    if image is None or not isinstance(origin, dict) or origin.get("kind") != "target-dump":
        raise FirmwareError("BIN load address is unknown; provide --address ADDRESS")
    matches = [
        segment
        for region in image.manifest["regions"]
        for segment in region["segments"]
        if (image.directory / segment["path"]).resolve() == source
        and segment.get("file_offset", 0) == 0
        and segment["size"] == source.stat().st_size
    ]
    if len(matches) != 1:
        raise FirmwareError("BIN load address is ambiguous; provide --address ADDRESS")
    segment = matches[0]
    return DumpSegmentOrigin(
        image.image_id, segment["start"], segment["sha256"], dict(image.manifest["target"])
    )


def _workspace_directory(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    if not root.is_dir():
        raise NotADirectoryError(f"Firmware workspace is not a directory: {root}")


def _save_staging_directory(staging: Path, root: Path, image_id: str) -> Path:
    destination = root / image_id
    if destination.exists():
        raise FirmwareError(f"firmware image already exists: {image_id}")
    staging.rename(destination)
    return destination


class FirmwareWorkspace:
    """Persist imported and acquired images beneath one local directory."""

    def __init__(self, root: Path) -> None:
        """Bind the workspace without creating files.

        Parameters
        ----------
        root
            Local directory in which each image gets its own manifest and artifacts.
        """
        self.root = root.expanduser().resolve()

    def _directories(self) -> tuple[Path, ...]:
        if not self.root.exists():
            return ()
        if not self.root.is_dir():
            raise NotADirectoryError(f"Firmware workspace is not a directory: {self.root}")
        return tuple(
            directory
            for directory in sorted(self.root.iterdir(), key=lambda entry: entry.name)
            if not directory.is_symlink() and directory.is_dir()
        )

    def list_images(self) -> tuple[FirmwareImage, ...]:
        """Return validated manifests in the workspace.

        Raises
        ------
        FirmwareError
            If an existing image directory contains an invalid manifest.
        OSError
            If the workspace cannot be inspected.
        """
        images = []
        for directory in self._directories():
            manifest = _load_manifest(directory / "manifest.json", directory.name)
            images.append(FirmwareImage(directory.name, directory, manifest))
        return tuple(images)

    def indexed_images(self) -> tuple[tuple[int, FirmwareImage], ...]:
        """Return images with persistent, workspace-local numeric indexes.

        Indexes are never reused, including when an image is removed.

        Raises
        ------
        FirmwareError
            If an image or the index location is invalid.
        OSError
            If the workspace cannot be inspected.
        sqlite3.Error
            If the index database cannot be read or updated.
        """
        images = self.list_images()
        if not images:
            return ()
        database = self.root / "firmware-index.sqlite3"
        if database.is_symlink():
            raise FirmwareError("firmware index database must not be a symbolic link")
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TABLE IF NOT EXISTS image_indexes ("
                "idx INTEGER PRIMARY KEY AUTOINCREMENT, image_id TEXT NOT NULL UNIQUE)"
            )
            existing = {
                image_id: index
                for index, image_id in db.execute("SELECT idx, image_id FROM image_indexes")
            }
            indexed: list[tuple[int, FirmwareImage]] = []
            for image in images:
                index = existing.get(image.image_id)
                if index is None:
                    cursor = db.execute(
                        "INSERT INTO image_indexes (image_id) VALUES (?)", (image.image_id,)
                    )
                    index = cursor.lastrowid
                    if index is None:
                        raise FirmwareError("firmware index could not be assigned")
                indexed.append((index, image))
        return tuple(sorted(indexed, key=lambda item: item[0]))

    def resolve_image(self, reference: str) -> FirmwareImage | None:
        """Resolve a UUID or a previously listed numeric index to a validated image.

        Parameters
        ----------
        reference : str
            Image UUID or decimal index from ``firmware list``.

        Returns
        -------
        FirmwareImage or None
            The selected image, or None if the reference no longer exists.

        Raises
        ------
        FirmwareError
            If the index is unavailable or the selected image is invalid.
        OSError
            If the workspace or image cannot be inspected.
        sqlite3.Error
            If the index database cannot be read.
        """
        if re.fullmatch(r"[0-9]+", reference) is None:
            return self.get_image(reference)
        if len(reference) > 19 or not 1 <= int(reference) <= 2**63 - 1:
            return None
        database = self.root / "firmware-index.sqlite3"
        if database.is_symlink():
            raise FirmwareError("firmware index database must not be a symbolic link")
        if not database.exists():
            raise FirmwareError("firmware index unavailable; run `firmware list` first")
        with closing(sqlite3.connect(database.absolute().as_uri() + "?mode=ro", uri=True)) as db:
            row = db.execute(
                "SELECT image_id FROM image_indexes WHERE idx = ?", (int(reference),)
            ).fetchone()
        return None if row is None else self.get_image(row[0])

    def inspect_images(self) -> tuple[tuple[FirmwareImage, ...], dict[str, str]]:
        """List valid images and report each unavailable image independently.

        Returns
        -------
        tuple[tuple[FirmwareImage, ...], dict[str, str]]
            Valid images and unavailable image IDs with their failure reasons.

        Raises
        ------
        OSError
            If the workspace itself cannot be inspected.
        """
        images: list[FirmwareImage] = []
        failures: dict[str, str] = {}
        for directory in self._directories():
            try:
                manifest = _load_manifest(directory / "manifest.json", directory.name)
            except (OSError, ValueError) as error:
                failures[directory.name] = str(error) or type(error).__name__
            else:
                images.append(FirmwareImage(directory.name, directory, manifest))
        return tuple(images), failures

    def get_image(self, image_id: str) -> FirmwareImage | None:
        """Return one validated image without loading unrelated image manifests.

        Parameters
        ----------
        image_id : str
            Exact image identifier.

        Returns
        -------
        FirmwareImage or None
            The validated selected image, or None if it does not exist.

        Raises
        ------
        FirmwareError
            If the selected image is invalid.
        OSError
            If the workspace or selected image cannot be inspected.
        """
        directory = next((item for item in self._directories() if item.name == image_id), None)
        if directory is None:
            return None
        return FirmwareImage(
            image_id, directory, _load_manifest(directory / "manifest.json", image_id)
        )

    def delete_image(self, image_id: str) -> None:
        """Delete an image and all of its local artifacts and analysis results.

        Parameters
        ----------
        image_id : str
            Exact validated image identifier.

        Raises
        ------
        FirmwareError
            If the image does not exist or is invalid.
        OSError
            If the image directory cannot be removed.
        """
        image = self.get_image(image_id)
        if image is None:
            raise FirmwareError(f"firmware image not found: {image_id}")
        shutil.rmtree(image.directory)

    def import_image(
        self,
        source: Path,
        load_address: int | None = None,
        *,
        dump_origin: DumpSegmentOrigin | None = None,
    ) -> FirmwareImage:
        """Import an ELF or raw BIN without requiring a connected target.

        Parameters
        ----------
        source
            Local ELF or BIN file to preserve in the workspace.
        load_address
            Required address for a raw BIN; ignored for an ELF.
        dump_origin : DumpSegmentOrigin or None
            Previously verified dump segment from which the BIN address was recovered.

        Raises
        ------
        FirmwareError
            If the file format, address or image contents are invalid.
        OSError
            If the source or workspace cannot be read or written.
        """
        source = source.expanduser()
        if not source.is_file():
            raise FileNotFoundError(f"Firmware image is not a file: {source}")
        image_format = source.suffix.lower().lstrip(".")
        if image_format not in {"elf", "bin"}:
            raise FirmwareError("supported firmware imports are ELF (.elf) and raw BIN (.bin)")
        if image_format == "bin":
            address = (
                _integer(load_address, "BIN load address") if load_address is not None else None
            )
            if address is None:
                raise FirmwareError("raw BIN imports require --address")
        elif load_address is not None:
            raise FirmwareError("--address is only valid for raw BIN imports")
        if dump_origin is not None and (
            image_format != "bin" or load_address != dump_origin.address
        ):
            raise FirmwareError("recorded dump address does not match the BIN import")

        _workspace_directory(self.root)
        image_id = str(uuid4())
        artifact_path = f"artifacts/firmware.{image_format}"
        with TemporaryDirectory(prefix=".firmware-import-", dir=self.root) as temporary:
            staging = Path(temporary)
            artifact = staging / artifact_path
            artifact.parent.mkdir(parents=True)
            size, digest = _copy_image(source, artifact)
            if dump_origin is not None and digest != dump_origin.sha256:
                raise FirmwareError("dump segment changed while it was being imported")
            if image_format == "elf":
                architecture, entrypoint, regions = _loadable_segments(
                    artifact, artifact_path, size
                )
            else:
                assert address is not None
                end = address + size
                if end > 1 << 64 or size == 0:
                    raise FirmwareError(
                        "BIN image must be non-empty and fit in the 64-bit address domain"
                    )
                architecture, entrypoint = None, None
                regions = [
                    {
                        "start": address,
                        "end": end,
                        "kind": "unknown",
                        "source": "bin",
                        "qualification": {
                            "status": "not-applicable",
                            "evidence": [
                                (
                                    f"Address from target-dump manifest {dump_origin.image_id}"
                                    if dump_origin is not None
                                    else "Explicit import address"
                                )
                                + "; not evidence of current target memory"
                            ],
                        },
                        "status": "imported",
                        "segments": [
                            {
                                "start": address,
                                "size": size,
                                "path": artifact_path,
                                "file_offset": 0,
                                "sha256": digest,
                            }
                        ],
                        "unreadable": [],
                    }
                ]
            manifest: dict[str, Any] = {
                "schema_version": FIRMWARE_MANIFEST_VERSION,
                "image_id": image_id,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "origin": {"kind": "import", "source": source.name},
                "target": {"architecture": architecture, "vendor": None, "soc": None},
                "entrypoint": entrypoint,
                "artifacts": [
                    {
                        "path": artifact_path,
                        "format": image_format,
                        "size": size,
                        "sha256": digest,
                    }
                ],
                "regions": regions,
            }
            if dump_origin is not None:
                manifest["origin"]["address_provenance"] = {
                    "kind": "target-dump",
                    "image_id": dump_origin.image_id,
                    "segment_sha256": dump_origin.sha256,
                }
                manifest["origin"]["source_target"] = dump_origin.target
            _manifest_file(staging / "manifest.json", manifest)
            destination = _save_staging_directory(staging, self.root, image_id)
        return FirmwareImage(image_id, destination, manifest)

    async def dump_region(
        self,
        client: FirmwareRpcRequester,
        context_token: str,
        candidate: Mapping[str, object],
        target: Mapping[str, object],
    ) -> FirmwareImage:
        """Acquire one explicitly selected Flash region in verified blocks.

        Failed blocks are recorded as unreadable and omitted from segment files;
        they are never replaced with placeholder bytes.
        """
        index = _integer(candidate.get("index"), "region index")
        start = _integer(candidate.get("start"), "Flash start address")
        end = _integer(candidate.get("end"), "Flash end address")
        if (
            candidate.get("qualified") is not True
            or candidate.get("kind") != "flash"
            or candidate.get("source") != "gdb-server"
            or start >= end
            or end > 1 << 64
            or index > 65535
        ):
            raise FirmwareError("selected range is not a qualified server-declared Flash region")
        if not isinstance(context_token, str) or _SHA256.fullmatch(context_token) is None:
            raise FirmwareError("invalid firmware dump context token")
        region_size = end - start
        if region_size > MAX_FIRMWARE_FILE_SIZE:
            raise FirmwareError(
                f"Flash region exceeds the {MAX_FIRMWARE_FILE_SIZE}-byte dump limit"
            )

        _workspace_directory(self.root)
        image_id = str(uuid4())
        with TemporaryDirectory(prefix=".firmware-dump-", dir=self.root) as temporary:
            staging = Path(temporary)
            segments_directory = staging / "segments"
            segments_directory.mkdir()
            segments: list[dict[str, Any]] = []
            unreadable: list[dict[str, Any]] = []
            segment_file: BinaryIO | None = None
            segment_digest = hashlib.sha256()
            segment_start = 0
            segment_size = 0

            def finish_segment() -> None:
                nonlocal segment_file, segment_size
                if segment_file is None:
                    return
                path = segment_file.name
                segment_file.close()
                relative = Path(path).relative_to(staging).as_posix()
                digest = segment_digest.hexdigest()
                segments.append(
                    {
                        "start": segment_start,
                        "size": segment_size,
                        "path": relative,
                        "sha256": digest,
                    }
                )
                segment_file = None
                segment_size = 0

            try:
                for offset in range(0, region_size, FIRMWARE_BLOCK_SIZE):
                    address = start + offset
                    size = min(FIRMWARE_BLOCK_SIZE, region_size - offset)
                    response = await client.request(
                        "firmware.dump.read",
                        {
                            "context_token": context_token,
                            "region_index": index,
                            "offset": offset,
                            "size": size,
                        },
                        timeout=300,
                    )
                    content, error = _decode_dump_block(response, address, size)
                    if error is not None:
                        finish_segment()
                        unreadable.append({"start": address, "size": size, "error": error})
                        continue
                    if content is None:
                        raise FirmwareError("firmware dump block has neither data nor an error")
                    if segment_file is None:
                        segment_start = address
                        segment_size = 0
                        segment_digest = hashlib.sha256()
                        segment_path = segments_directory / (
                            f"region-{index:05d}-segment-{len(segments):05d}.bin"
                        )
                        segment_file = segment_path.open("xb")
                    segment_file.write(content)
                    segment_digest.update(content)
                    segment_size += len(content)
            finally:
                finish_segment()

            artifact_entries = [
                {
                    "path": segment["path"],
                    "format": "bin",
                    "size": segment["size"],
                    "sha256": segment["sha256"],
                }
                for segment in segments
            ]
            manifest: dict[str, Any] = {
                "schema_version": FIRMWARE_MANIFEST_VERSION,
                "image_id": image_id,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "origin": {"kind": "target-dump"},
                "target": dict(target),
                "artifacts": artifact_entries,
                "regions": [
                    {
                        "start": start,
                        "end": end,
                        "kind": "flash",
                        "source": "gdb-server",
                        "qualification": {
                            "status": "endpoint-verified",
                            "evidence": [str(candidate.get("qualification", ""))],
                        },
                        "status": (
                            "partial"
                            if unreadable and segments
                            else "unreadable" if unreadable else "complete"
                        ),
                        "segments": segments,
                        "unreadable": unreadable,
                    }
                ],
            }
            _manifest_file(staging / "manifest.json", manifest)
            destination = _save_staging_directory(staging, self.root, image_id)
        return FirmwareImage(image_id, destination, manifest)


def _decode_dump_block(
    response: object, expected_address: int, expected_size: int
) -> tuple[bytes | None, str | None]:
    if (
        not isinstance(response, dict)
        or isinstance(response.get("schema_version"), bool)
        or response.get("schema_version") != 1
    ):
        raise FirmwareError("pyGdbServer returned a malformed firmware dump block")
    address, size = response.get("address"), response.get("size")
    if (
        isinstance(address, bool)
        or not isinstance(address, int)
        or address != expected_address
        or isinstance(size, bool)
        or not isinstance(size, int)
        or size != expected_size
    ):
        raise FirmwareError("firmware dump response does not match the requested block")
    status = response.get("status")
    if status == "unreadable":
        error = response.get("error")
        if not isinstance(error, str) or not error.strip():
            raise FirmwareError("unreadable firmware block has no error description")
        return None, error
    if status != "readable":
        raise FirmwareError("firmware dump block has an unknown status")
    encoded = response.get("content")
    if not isinstance(encoded, str):
        raise FirmwareError("readable firmware block has no base64 content")
    try:
        content = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as error:
        raise FirmwareError("firmware dump block is not valid base64") from error
    if len(content) != expected_size:
        raise FirmwareError("firmware dump block has an unexpected decoded size")
    return content, None


def decode_dump_candidates(
    value: object,
) -> tuple[str, dict[str, Any], tuple[dict[str, Any], ...]]:
    """Validate the versioned candidate response before exposing it to dashboard commands."""
    if (
        not isinstance(value, dict)
        or isinstance(value.get("schema_version"), bool)
        or value.get("schema_version") != 1
    ):
        raise FirmwareError("pyGdbServer returned malformed firmware dump candidates")
    token = value.get("context_token")
    target = value.get("target")
    regions = value.get("regions")
    if not isinstance(token, str) or _SHA256.fullmatch(token) is None:
        raise FirmwareError("pyGdbServer returned an invalid firmware dump context token")
    if not isinstance(target, dict) or not isinstance(regions, list):
        raise FirmwareError("pyGdbServer returned malformed firmware dump metadata")
    result: list[dict[str, Any]] = []
    seen: set[int] = set()
    for region in regions:
        if not isinstance(region, dict):
            raise FirmwareError("pyGdbServer returned a malformed Flash region")
        index = _integer(region.get("index"), "region index")
        start = _integer(region.get("start"), "Flash start address")
        end = _integer(region.get("end"), "Flash end address")
        if (
            index in seen
            or start >= end
            or end > 1 << 64
            or index > 65535
            or region.get("kind") != "flash"
            or region.get("source") != "gdb-server"
            or not isinstance(region.get("qualified"), bool)
            or not isinstance(region.get("qualification"), str)
        ):
            raise FirmwareError("pyGdbServer returned an invalid Flash candidate")
        seen.add(index)
        result.append(dict(region))
    return token, dict(target), tuple(result)
