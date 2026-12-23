# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded architecture hypotheses for a single raw firmware segment."""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import importlib
import json
from pathlib import Path
import shutil
import struct
from tempfile import TemporaryDirectory
from typing import Iterator
from uuid import uuid4

from ..firmware import FirmwareImage, FirmwareWorkspace, firmware_input_identity
from ..llm.contracts import JsonObject, JsonValue
from .provider import AnalysisError

_MODELS = {
    "cortex-m": "ARMCortexM",
    "arm": "ARMEL",
    "aarch64": "AARCH64",
    "riscv64": "RISCV64",
}
_SETTINGS = "raw-model-v1.json"
_SAMPLE_SIZE = 128


@dataclass(frozen=True)
class RawModel:
    """An explicitly selected or heuristically inferred raw binary model."""

    architecture: str
    entry: int
    source: str

    @property
    def angr_architecture(self) -> str:
        """Return the matching angr architecture identifier."""
        return _MODELS[self.architecture]

    def limitation(self) -> str:
        """Describe the model assumption for persisted analysis evidence."""
        return (
            f"Raw binary model: {self.architecture}, little-endian, entry {self.entry:#x}; "
            f"{self.source}. Confidence is unverified; architecture and entry are assumptions."
        )


@contextmanager
def staged_raw_binary(image: FirmwareImage) -> Iterator[tuple[Path, int, int, str]]:
    """Yield a digest-verified copy of a single, fully represented raw segment."""
    selected = FirmwareWorkspace(image.directory.parent).get_image(image.image_id)
    if selected is None or selected.directory != image.directory:
        raise AnalysisError("firmware image is missing or is not in its workspace")
    digest, base = firmware_input_identity(selected)
    artifacts = selected.manifest["artifacts"]
    segments = [
        segment for region in selected.manifest["regions"] for segment in region["segments"]
    ]
    if (
        base is None
        or len(artifacts) != 1
        or artifacts[0]["format"] != "bin"
        or len(segments) != 1
        or segments[0]["path"] != artifacts[0]["path"]
        or segments[0].get("file_offset", 0) != 0
        or segments[0]["size"] != artifacts[0]["size"]
    ):
        raise AnalysisError("raw analysis requires one complete binary segment")
    artifact = artifacts[0]
    with TemporaryDirectory(prefix="silicore-raw-") as directory:
        staged = Path(directory) / "firmware.bin"
        shutil.copyfile(selected.directory / artifact["path"], staged)
        with staged.open("rb") as stream:
            staged_digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if staged_digest != artifact["sha256"]:
            raise AnalysisError("firmware artifact changed while staging")
        yield staged, base, artifact["size"], digest
    current_digest, current_base = firmware_input_identity(selected)
    if (current_digest, current_base) != (digest, base):
        raise AnalysisError("firmware image changed during raw analysis")


def _entry_and_sample(path: Path, base: int, size: int) -> tuple[int | None, bytes]:
    with path.open("rb") as stream:
        vector = stream.read(8)
        entry = None
        if len(vector) == 8:
            stack, reset = struct.unpack("<II", vector)
            if (
                0x20000000 <= stack <= 0x40000000
                and stack % 4 == 0
                and reset & 1
                and base <= reset - 1 < base + size
            ):
                entry = reset
        offset = (entry & ~1) - base if entry is not None else 0
        stream.seek(offset)
        return entry, stream.read(_SAMPLE_SIZE)


def detect_raw_architectures(path: Path, base: int, size: int) -> JsonObject:
    """Propose little-endian embedded architectures without claiming certainty."""
    capstone = importlib.import_module("capstone")
    entry, sample = _entry_and_sample(path, base, size)
    if not sample:
        raise AnalysisError("raw firmware has no bytes available for architecture detection")
    options = (
        ("cortex-m", capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS),
        ("arm", capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
        ("aarch64", capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
        ("riscv64", capstone.CS_ARCH_RISCV, capstone.CS_MODE_RISCV64 | capstone.CS_MODE_RISCVC),
    )
    results: list[JsonValue] = []
    scores: dict[str, int] = {}
    for name, architecture, mode in options:
        try:
            instructions = list(
                capstone.Cs(architecture, mode).disasm(
                    sample, (entry & ~1) if entry is not None else base
                )
            )
        except capstone.CsError as error:
            raise AnalysisError(f"Capstone could not test {name}: {error}") from error
        decoded = sum(instruction.size for instruction in instructions)
        scores[name] = decoded * 100 // len(sample)
        results.append(
            {
                "architecture": name,
                "decoded_bytes": decoded,
                "sample_bytes": len(sample),
                "decoded_percent": scores[name],
                "instruction_count": len(instructions),
            }
        )
    other_best = max(value for name, value in scores.items() if name != "cortex-m")
    automatic = (
        entry is not None
        and len(sample) >= 8
        and sample not in (b"\x00" * len(sample), b"\xff" * len(sample))
        and scores["cortex-m"] >= 75
        and scores["cortex-m"] >= other_best + 25
    )
    return {
        "candidates": results,
        "cortex_m_vector_entry": f"0x{entry:x}" if entry is not None else None,
        "automatic_architecture": "cortex-m" if automatic else None,
        "limitations": [
            "Capstone decoding is heuristic and does not prove the instruction set or entry point.",
            "Only little-endian Cortex-M, ARM, AArch64 and RISC-V 64 are considered.",
            "Xtensa and RISC-V 32 are not supported by this angr backend.",
        ],
    }


def _settings_path(image: FirmwareImage) -> Path:
    directory = image.directory / "analysis"
    if directory.is_symlink():
        raise AnalysisError("firmware analysis directory must not be a symbolic link")
    path = directory / _SETTINGS
    if path.is_symlink():
        raise AnalysisError("raw architecture settings must not be a symbolic link")
    return path


def resolve_raw_model(
    image: FirmwareImage, path: Path, base: int, size: int, digest: str
) -> RawModel:
    """Resolve the saved human selection or a single supported heuristic."""
    model = try_raw_model(image, path, base, size, digest)
    if model is None:
        raise AnalysisError(
            "raw firmware architecture is ambiguous or unsupported; "
            "run `firmware architecture IMAGE_ID` and select a supported model explicitly"
        )
    return model


def try_raw_model(
    image: FirmwareImage, path: Path, base: int, size: int, digest: str
) -> RawModel | None:
    """Return a model when a human selected one or the heuristic is unambiguous."""
    settings = _settings_path(image)
    if settings.exists():
        try:
            value = json.loads(settings.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise AnalysisError(f"cannot read raw architecture selection: {error}") from error
        if (
            not isinstance(value, dict)
            or type(value.get("schema_version")) is not int
            or value.get("schema_version") != 1
            or value.get("image_id") != image.image_id
            or value.get("sha256") != digest
            or type(value.get("base")) is not int
            or value.get("base") != base
            or not isinstance(value.get("architecture"), str)
            or value["architecture"] not in _MODELS
            or type(value.get("entry")) is not int
        ):
            raise AnalysisError("raw architecture selection is invalid or does not match the image")
        return _validated_model(
            value["architecture"], value["entry"], base, size, "operator-selected"
        )
    detection = detect_raw_architectures(path, base, size)
    architecture = detection["automatic_architecture"]
    entry = detection["cortex_m_vector_entry"]
    if architecture != "cortex-m" or not isinstance(entry, str):
        return None
    return _validated_model(architecture, int(entry, 16), base, size, "Capstone/vector heuristic")


def _validated_model(architecture: str, entry: int, base: int, size: int, source: str) -> RawModel:
    if architecture not in _MODELS:
        raise AnalysisError("architecture must be cortex-m, arm, aarch64, or riscv64")
    physical = entry & ~1 if architecture == "cortex-m" else entry
    if not base <= physical < base + size:
        raise AnalysisError("entry address must be inside the raw binary segment")
    if architecture == "cortex-m" and not entry & 1:
        raise AnalysisError("Cortex-M entry address must have the Thumb bit set")
    if architecture == "aarch64" and entry % 4:
        raise AnalysisError("AArch64 entry address must be four-byte aligned")
    if architecture == "riscv64" and entry % 2:
        raise AnalysisError("RISC-V entry address must be two-byte aligned")
    return RawModel(architecture, entry, source)


def inspect_raw_architecture(image: FirmwareImage) -> JsonObject:
    """Inspect bounded architecture candidates for one local raw image."""
    with staged_raw_binary(image) as (path, base, size, digest):
        result = detect_raw_architectures(path, base, size)
        if _settings_path(image).exists():
            model = resolve_raw_model(image, path, base, size, digest)
            result["selected"] = {
                "architecture": model.architecture,
                "entry": f"0x{model.entry:x}",
                "source": model.source,
            }
        result.update(image_id=image.image_id, sha256=digest, base=f"0x{base:x}")
        return result


def select_raw_architecture(image: FirmwareImage, architecture: str, entry: int) -> JsonObject:
    """Save an explicit model selection bound to the current firmware input."""
    with staged_raw_binary(image) as (_, base, size, digest):
        model = _validated_model(architecture, entry, base, size, "operator-selected")
        result: JsonObject = {
            "schema_version": 1,
            "image_id": image.image_id,
            "sha256": digest,
            "base": base,
            "architecture": model.architecture,
            "entry": model.entry,
        }
        destination = _settings_path(image)
        destination.parent.mkdir(exist_ok=True)
        temporary = destination.parent / f".{_SETTINGS}-{uuid4().hex}.tmp"
        try:
            with temporary.open("x", encoding="utf-8") as output:
                json.dump(result, output, indent=2)
                output.write("\n")
            temporary.replace(destination)
        except OSError:
            temporary.unlink(missing_ok=True)
            raise
        return result
