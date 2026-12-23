# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Ghidra Headless implementation of the dashboard analysis-provider contract."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import importlib
from importlib.metadata import PackageNotFoundError, version
import json
import math
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
from tempfile import TemporaryDirectory
from threading import RLock, current_thread, main_thread
from typing import Any, BinaryIO, Generator, Literal, Sequence

from jsonschema import Draft202012Validator, ValidationError

from ..firmware import (
    FirmwareError,
    FirmwareImage,
    firmware_input_identity,
    firmware_segments_digest,
)
from ..llm.contracts import JsonObject, JsonValue
from .ghidra_dataflow import GhidraDataflow, SnapshotReader
from .provider import AnalysisError, AnalysisInteractionProvider
from .raw_architecture import RawModel, staged_raw_binary, try_raw_model

_MINIMUM_GHIDRA_VERSION = (12, 0)
_MINIMUM_PYGHIDRA_VERSION = (3, 2)
_GHIDRA_VERSION = re.compile(r"^\s*application\.version\s*=\s*(\d+)\.(\d+)", re.MULTILINE)
_LANGUAGE_ID = re.compile(r"[A-Za-z0-9_.-]+:(?:LE|BE):[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+")
_CORTEX_M_GDB_VARIANTS = {
    "armv6-m": "armv6-m",
    "armv6s-m": "armv6-m",
    "armv7-m": "armv7-m",
    "armv7e-m": "armv7e-m",
    "armv8-m.base": "armv8-m baseline",
    "armv8-m.main": "armv8-m mainline",
    "armv8.1-m.main": "armv8.1-m mainline",
}
_CORTEX_M_PROBE_VARIANTS = {
    "armv6-m": "Cortex",
    "armv7-m": "Cortex",
    "armv7e-m": "Cortex",
    "armv8-m baseline": "v8-m",
    "armv8-m mainline": "v8-m",
    "armv8.1-m mainline": "v8-m",
}
_GDB_LITTLE_ENDIAN_LANGUAGES = {
    "aarch64": "AARCH64:LE:64:v8A",
    "riscv:rv32": "RISCV:LE:32:default",
    "riscv:rv64": "RISCV:LE:64:default",
}
_MAX_ANALYSIS_SECONDS = 900
_DECOMPILER_TIMEOUT_SECONDS = 60
_MAX_FUNCTION_RESULTS = 100
_SCHEMA_NAME = "firmware-analysis-v1.schema.json"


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


@dataclass(frozen=True)
class _StagedSegment:
    path: Path
    start: int
    size: int


class GhidraProvider(AnalysisInteractionProvider):
    """Control headless Ghidra through PyGhidra and the dashboard."""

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
        self._validate_installation()
        try:
            pyghidra_version = version("pyghidra")
            self._pyghidra = importlib.import_module("pyghidra")
            self._jpype = importlib.import_module("jpype")
        except (ImportError, PackageNotFoundError) as error:
            raise AnalysisError(
                "PyGhidra is not installed; install the silicore-toolkit[ghidra] extra"
            ) from error
        pyghidra_version_match = re.match(r"^(\d+)\.(\d+)", pyghidra_version)
        if (
            pyghidra_version_match is None
            or tuple(int(part) for part in pyghidra_version_match.groups())
            < _MINIMUM_PYGHIDRA_VERSION
        ):
            raise AnalysisError(f"PyGhidra 3.2 or newer is required; found {pyghidra_version}")
        if language_id is not None and _LANGUAGE_ID.fullmatch(language_id) is None:
            raise AnalysisError(f"invalid Ghidra language ID: {language_id!r}")
        self.language_id = language_id
        self._lock = RLock()

    def _validate_installation(self) -> None:
        properties = self.ghidra_home / "Ghidra" / "application.properties"
        if not properties.is_file():
            raise AnalysisError(f"Ghidra installation metadata not found: {properties}")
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

    def analyze(self, image: FirmwareImage) -> JsonObject:
        """Analyze a validated ELF/BIN firmware image through PyGhidra.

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
            if elf_artifacts:
                if len(elf_artifacts) != 1 or len(artifacts) != 1:
                    raise AnalysisError("Ghidra analysis requires one unambiguous ELF artifact")
                artifact = elf_artifacts[0]
                import_path = temporary / "firmware.elf"
                self._copy_verified_range(
                    artifact.path, import_path, 0, artifact.size, artifact.digest
                )
                input_digest = artifact.digest
                language_id = None
                load_address = None
                staged_segments: tuple[_StagedSegment, ...] = ()
                reset_entry = None
                raw_model = None
            else:
                segments = self._load_segments(image, artifacts)
                if not segments:
                    raise AnalysisError("firmware image contains no readable binary segments")
                language_id, raw_model = self._language_choice(image)
                staged: list[_StagedSegment] = []
                for index, segment in enumerate(segments):
                    staged_path = temporary / f"segment-{index:04d}.bin"
                    self._copy_verified_range(
                        segment.artifact.path,
                        staged_path,
                        segment.file_offset,
                        segment.size,
                        segment.digest,
                    )
                    staged.append(_StagedSegment(staged_path, segment.start, segment.size))
                primary, *remaining = staged
                import_path = primary.path
                load_address = primary.start
                staged_segments = tuple(remaining)
                input_digest = self._segments_digest(segments)
                reset_entry = self._cortex_m_reset_entry(
                    image, language_id, (primary, *staged_segments)
                )
                if raw_model is not None and raw_model.architecture == "cortex-m":
                    reset_entry = raw_model.entry & ~1

            project_path = self._project_path(image, input_digest)
            try:
                project_path.mkdir(parents=True, exist_ok=True)
            except OSError as error:
                raise AnalysisError(f"cannot create Ghidra project directory: {error}") from error
            with self._lock:
                self._start_runtime()
                try:
                    result = self._analyze_program(
                        project_path,
                        import_path,
                        image.image_id,
                        input_digest,
                        language_id,
                        load_address,
                        staged_segments,
                        reset_entry,
                    )
                except AnalysisError:
                    raise
                except self._external_errors as error:
                    raise AnalysisError(f"PyGhidra analysis failed: {error}") from error
            if raw_model is not None:
                limitations = result.setdefault("limitations", [])
                if not isinstance(limitations, list):
                    raise AnalysisError("Ghidra returned invalid analysis limitations")
                limitations.append(
                    raw_model.limitation()
                    + f" Generic Ghidra language {language_id} may not match the processor variant."
                )
            return self._validate_result(result, image.image_id, input_digest)

    def _start_runtime(self) -> None:
        if self._pyghidra.started():
            return
        try:
            self._pyghidra.start(install_dir=self.ghidra_home)
            if current_thread() is not main_thread():
                # The JVM's initial thread is non-daemon, unlike later JPype attachments.
                self._jpype.java.lang.Thread.detach()
        except self._external_errors as error:
            raise AnalysisError(f"could not start PyGhidra in headless mode: {error}") from error

    @property
    def _external_errors(self) -> tuple[type[BaseException], ...]:
        return (
            ImportError,
            OSError,
            RuntimeError,
            ValueError,
            subprocess.SubprocessError,
            self._jpype.JException,
        )

    def _analyze_program(
        self,
        project_path: Path,
        import_path: Path,
        image_id: str,
        input_digest: str,
        language_id: str | None,
        load_address: int | None,
        extra_segments: tuple[_StagedSegment, ...],
        reset_entry: int | None = None,
    ) -> JsonObject:
        api = self._pyghidra
        program_name = "firmware"
        program_path = f"/{program_name}"
        with self._project_context(project_path, create=True) as project:
            new_program = project.getProjectData().getFile(program_path) is None
            if new_program:
                loader = api.program_loader().project(project).source(str(import_path))
                loader = loader.name(program_name)
                if language_id is not None:
                    if load_address is None:
                        raise AnalysisError("raw binary load address is missing")
                    loader = (
                        loader.loaders("BinaryLoader")
                        .language(language_id)
                        .addLoaderArg("-loader-baseAddr", f"0x{load_address:x}")
                    )
                load_results = loader.load()
                try:
                    load_results.save(api.task_monitor())
                finally:
                    load_results.close()

            with api.program_context(project, program_path) as program:
                if not new_program and language_id is not None:
                    existing_language = str(program.getLanguage().getLanguageID())
                    if existing_language != language_id:
                        raise AnalysisError(
                            f"existing Ghidra project uses {existing_language}, but this analysis "
                            f"requires {language_id}; use the existing language or acquire/import "
                            "another image"
                        )
                if load_address is not None:
                    self._validate_loaded_segment(program, load_address, import_path.stat().st_size)
                    self._validate_loaded_bytes(
                        program, import_path, load_address, import_path.stat().st_size
                    )
                if extra_segments:
                    self._add_extra_segments(api, program, extra_segments)
                    for segment in extra_segments:
                        self._validate_loaded_segment(program, segment.start, segment.size)
                        self._validate_loaded_bytes(
                            program, segment.path, segment.start, segment.size
                        )
                added_entry = (
                    self._seed_reset_entry(api, program, reset_entry)
                    if reset_entry is not None
                    else False
                )
                program_utilities = importlib.import_module("ghidra.program.util")
                program_utilities_class = getattr(program_utilities, "GhidraProgramUtilities")

                if added_entry or program_utilities_class.shouldAskToAnalyze(program):
                    api.analyze(program, api.task_monitor(_MAX_ANALYSIS_SECONDS))
                if load_address is not None:
                    self._validate_loaded_bytes(
                        program, import_path, load_address, import_path.stat().st_size
                    )
                    for segment in extra_segments:
                        self._validate_loaded_bytes(
                            program, segment.path, segment.start, segment.size
                        )
                program.save("Silicore firmware analysis", api.task_monitor())
                project.save()
                return self._export_program(api, program, image_id, input_digest, load_address)

    @staticmethod
    def _cortex_m_reset_entry(
        image: FirmwareImage, language_id: str, segments: tuple[_StagedSegment, ...]
    ) -> int | None:
        origin = image.manifest.get("origin")
        target = image.manifest.get("target")
        regions = image.manifest.get("regions")
        if (
            not isinstance(origin, dict)
            or origin.get("kind") != "target-dump"
            or not isinstance(target, dict)
            or not isinstance(regions, list)
            or not segments
        ):
            return None
        architecture = target.get("architecture")
        variant_fact = target.get("architecture_variant")
        order = target.get("gdb_byte_order")
        variant = variant_fact.get("value") if isinstance(variant_fact, dict) else None
        if (
            not isinstance(architecture, str)
            or not isinstance(order, dict)
            or order.get("value") != "little"
        ):
            return None
        name = architecture.strip().casefold()
        gdb_variant = _CORTEX_M_GDB_VARIANTS.get(name)
        probe_variant = variant.strip().casefold() if isinstance(variant, str) else None
        if probe_variant is not None and (
            probe_variant not in _CORTEX_M_PROBE_VARIANTS
            or (name != "arm" and gdb_variant != probe_variant)
        ):
            return None
        cortex_variant = probe_variant or gdb_variant
        if (
            cortex_variant is None
            or language_id != f"ARM:LE:32:{_CORTEX_M_PROBE_VARIANTS[cortex_variant]}"
        ):
            return None
        first = segments[0]
        if first.size < 8 or not any(
            isinstance(region, dict)
            and region.get("kind") == "flash"
            and region.get("start") == first.start
            for region in regions
        ):
            return None
        try:
            with first.path.open("rb") as source:
                header = source.read(8)
        except OSError as error:
            raise AnalysisError(f"cannot read staged Cortex-M vector table: {error}") from error
        if len(header) != 8:
            raise AnalysisError("staged Cortex-M vector table is incomplete")
        stack = int.from_bytes(header[:4], "little")
        reset = int.from_bytes(header[4:], "little")
        entry = reset & ~1
        if (
            stack == 0
            or stack & 3
            or not reset & 1
            or entry < first.start + 8
            or not any(
                segment.start <= entry and entry + 2 <= segment.start + segment.size
                for segment in segments
            )
        ):
            return None
        return entry

    @staticmethod
    def _seed_reset_entry(api: Any, program: Any, entry: int) -> bool:
        address = program.getAddressFactory().getDefaultAddressSpace().getAddress(f"0x{entry:x}")
        manager = program.getFunctionManager()
        if manager.getFunctionAt(address) is not None:
            return False
        if manager.getFunctionContaining(address) is not None:
            raise AnalysisError(f"reset entry {address} overlaps an existing Ghidra function")
        flat_api = getattr(importlib.import_module("ghidra.program.flatapi"), "FlatProgramAPI")
        flat = flat_api(program)
        with api.transaction(program, "Seed Cortex-M reset handler"):
            if program.getListing().getInstructionAt(address) is None:
                if not flat.disassemble(address):
                    raise AnalysisError(f"cannot disassemble Cortex-M reset entry {address}")
            if flat.createFunction(address, None) is None:
                raise AnalysisError(f"cannot create Cortex-M reset function at {address}")
            flat.addEntryPoint(address)
        return True

    @contextmanager
    def _project_context(
        self, project_path: Path, create: bool = False
    ) -> Generator[Any, None, None]:
        with ExitStack() as stack:
            if any(part.startswith(".") for part in project_path.parts):
                temporary = Path(stack.enter_context(TemporaryDirectory(prefix="silicore-ghidra-")))
                if any(part.startswith(".") for part in temporary.parts):
                    raise AnalysisError("temporary directory is not a valid Ghidra project path")
                alias = temporary / "project"
                try:
                    alias.symlink_to(project_path, target_is_directory=True)
                except OSError as error:
                    raise AnalysisError(
                        f"cannot create temporary Ghidra project alias: {error}"
                    ) from error
                project_path = alias
            project = self._pyghidra.open_project(str(project_path), "silicore", create=create)
            try:
                yield project
            finally:
                project.close()

    @staticmethod
    def _validate_loaded_segment(program: Any, start: int, size: int) -> None:
        address = program.getAddressFactory().getDefaultAddressSpace().getAddress(f"0x{start:x}")
        block = program.getMemory().getBlock(address)
        if (
            block is None
            or GhidraProvider._address(block.getStart()) != start
            or int(block.getSize()) != size
        ):
            raise AnalysisError(
                "Ghidra project does not contain the firmware at its expected "
                "load address; reimport the image or remove the native project "
                "after backing it up"
            )

    def _validate_loaded_bytes(
        self,
        program: Any,
        path: Path,
        start: int,
        size: int,
        offset: int = 0,
        expected_digest: str | None = None,
    ) -> None:
        memory = program.getMemory()
        space = program.getAddressFactory().getDefaultAddressSpace()
        digest = sha256()
        processed = 0
        try:
            with path.open("rb") as source:
                source.seek(offset)
                while processed < size:
                    chunk = source.read(min(64 * 1024, size - processed))
                    if not chunk:
                        raise AnalysisError("firmware segment ended before its declared file range")
                    digest.update(chunk)
                    address = space.getAddress(f"0x{start + processed:x}")
                    data = self._jpype.JArray(self._jpype.JByte)(len(chunk))
                    if int(memory.getBytes(address, data)) != len(chunk) or bytes(data) != chunk:
                        raise AnalysisError(
                            "Ghidra project bytes differ from the firmware image; "
                            "back up and remove the native project or reimport the image"
                        )
                    processed += len(chunk)
        except OSError as error:
            raise AnalysisError(f"cannot verify Ghidra project bytes: {error}") from error
        if expected_digest is not None and digest.hexdigest() != expected_digest:
            raise AnalysisError("firmware segment digest does not match its manifest")

    @staticmethod
    def _add_extra_segments(api: Any, program: Any, segments: tuple[_StagedSegment, ...]) -> None:
        java_io = importlib.import_module("java.io")
        file_input_stream = getattr(java_io, "FileInputStream")

        memory = program.getMemory()
        address_space = program.getAddressFactory().getDefaultAddressSpace()
        with api.transaction(program, "Load discontiguous firmware segments"):
            for index, segment in enumerate(segments, start=1):
                address = address_space.getAddress(f"0x{segment.start:x}")
                block_name = f"silicore_segment_{index:04d}"
                existing = memory.getBlock(address)
                if existing is not None:
                    if (
                        existing.getName() == block_name
                        and existing.getStart().equals(address)
                        and existing.getSize() == segment.size
                    ):
                        continue
                    raise AnalysisError(
                        f"firmware segment overlaps existing Ghidra memory at {address}"
                    )
                stream = file_input_stream(str(segment.path))
                try:
                    memory.createInitializedBlock(
                        block_name,
                        address,
                        stream,
                        segment.size,
                        api.task_monitor(),
                        False,
                    )
                finally:
                    stream.close()

    @staticmethod
    def _export_program(
        api: Any, program: Any, image_id: str, input_digest: str, load_address: int | None
    ) -> JsonObject:
        language = program.getLanguage()
        result: JsonObject = {
            "schema_version": 1,
            "provider": GhidraProvider.provider_id,
            "input": {"image_id": image_id, "sha256": input_digest},
            "program": {
                "name": str(program.getName()),
                "format": str(program.getExecutableFormat()),
                "language_id": str(language.getLanguageID()),
                "compiler_spec_id": str(program.getCompilerSpec().getCompilerSpecID()),
                "endianness": "big" if language.isBigEndian() else "little",
                "image_base": (
                    GhidraProvider._address(program.getImageBase())
                    if load_address is None
                    else load_address
                ),
            },
        }
        functions: list[JsonValue] = []
        iterator = program.getFunctionManager().getFunctions(True)
        while iterator.hasNext():
            functions.append(GhidraProvider._export_function(api, program, iterator.next()))
        result["functions"] = functions
        return result

    @staticmethod
    def _export_function(api: Any, program: Any, function: Any) -> JsonObject:
        body = function.getBody()
        instructions: list[JsonValue] = []
        memory_references: list[JsonValue] = []
        calls: list[JsonValue] = []
        iterator = program.getListing().getInstructions(body, True)
        while iterator.hasNext():
            instruction = iterator.next()
            instruction_address = GhidraProvider._address(instruction.getAddress())
            parsed_bytes = bytes(int(value) & 0xFF for value in instruction.getParsedBytes())
            operands: list[JsonValue] = [
                str(instruction.getDefaultOperandRepresentation(index))
                for index in range(instruction.getNumOperands())
            ]
            instructions.append(
                {
                    "address": instruction_address,
                    "bytes": parsed_bytes.hex(),
                    "mnemonic": str(instruction.getMnemonicString()),
                    "operands": operands,
                }
            )
            for reference in instruction.getReferencesFrom():
                reference_type = reference.getReferenceType()
                target_address = reference.getToAddress()
                if reference.isMemoryReference():
                    memory_references.append(
                        {
                            "source": instruction_address,
                            "target": GhidraProvider._address(target_address),
                            "kind": str(reference_type.getName()),
                        }
                    )
                if reference_type.isCall():
                    target = program.getFunctionManager().getFunctionAt(target_address)
                    calls.append(
                        {
                            "source": instruction_address,
                            "target": GhidraProvider._address(target_address),
                            "target_name": str(target.getName()) if target is not None else None,
                        }
                    )
        result: JsonObject = {
            "start": GhidraProvider._address(function.getEntryPoint()),
            "end": GhidraProvider._address(body.getMaxAddress()) + 1,
            "name": str(function.getName()),
        }
        result["instructions"] = instructions
        result["memory_references"] = memory_references
        result["calls"] = calls
        result["basic_blocks"] = GhidraProvider._export_basic_blocks(api, program, body)
        return result

    @staticmethod
    def _export_basic_blocks(api: Any, program: Any, body: Any) -> list[JsonValue]:
        block_module = importlib.import_module("ghidra.program.model.block")
        basic_block_model = getattr(block_module, "BasicBlockModel")

        model = basic_block_model(program)
        blocks = model.getCodeBlocksContaining(body, api.task_monitor())
        result: list[JsonValue] = []
        while blocks.hasNext():
            block = blocks.next()
            successors = block.getDestinations(api.task_monitor())
            destinations: list[JsonValue] = []
            while successors.hasNext():
                destinations.append(
                    GhidraProvider._address(successors.next().getDestinationAddress())
                )
            result_item: JsonObject = {
                "start": GhidraProvider._address(block.getMinAddress()),
                "end": GhidraProvider._address(block.getMaxAddress()) + 1,
            }
            result_item["successors"] = destinations
            result.append(result_item)
        return result

    @staticmethod
    def _address(address: Any) -> int:
        value = int(address.getOffset())
        return value if value >= 0 else value + (1 << 64)

    def list_functions(
        self, image: FirmwareImage, filter_text: str = ""
    ) -> tuple[list[JsonObject], bool]:
        """List analyzed functions, optionally filtering by a case-insensitive name.

        Parameters
        ----------
        image : FirmwareImage
            Image previously analyzed by this provider.
        filter_text : str, default ""
            Case-insensitive substring matched against function names.

        Returns
        -------
        tuple[list[JsonObject], bool]
            Function addresses and names, plus a flag indicating that results were truncated.

        Raises
        ------
        AnalysisError
            If no persistent Ghidra project exists or querying it fails.
        """
        with self._lock:
            self._start_runtime()
            try:
                with self._program_context(image) as program:
                    functions: list[JsonObject] = []
                    needle = filter_text.casefold()
                    iterator = program.getFunctionManager().getFunctions(True)
                    truncated = False
                    while iterator.hasNext():
                        function = iterator.next()
                        name = str(function.getName())
                        if needle and needle not in name.casefold():
                            continue
                        if len(functions) == _MAX_FUNCTION_RESULTS:
                            truncated = True
                            break
                        functions.append(
                            {
                                "address": self._address(function.getEntryPoint()),
                                "name": name,
                            }
                        )
                    return functions, truncated
            except AnalysisError:
                raise
            except self._external_errors as error:
                raise AnalysisError(f"could not list Ghidra functions: {error}") from error

    def decompile(self, image: FirmwareImage, address: str) -> str:
        """Return Ghidra's decompilation for the function at an entry address.

        Parameters
        ----------
        image : FirmwareImage
            Image previously analyzed by this provider.
        address : str
            Function entry address in hexadecimal (``0x...``) or decimal.

        Returns
        -------
        str
            C-like decompilation text produced by Ghidra.

        Raises
        ------
        AnalysisError
            If the address is invalid, no function starts there, or decompilation fails.
        """
        try:
            numeric_address = int(address, 0) if address.lower().startswith("0x") else int(address)
        except ValueError as error:
            raise AnalysisError(f"invalid function address: {address!r}") from error
        if not 0 <= numeric_address < 1 << 64:
            raise AnalysisError(f"function address is outside the 64-bit address domain: {address}")

        with self._lock:
            self._start_runtime()
            decompiler: Any | None = None
            try:
                with self._program_context(image) as program:
                    address_space = program.getAddressFactory().getDefaultAddressSpace()
                    function_address = address_space.getAddress(f"0x{numeric_address:x}")
                    function = program.getFunctionManager().getFunctionAt(function_address)
                    if function is None:
                        raise AnalysisError(f"no function starts at address 0x{numeric_address:x}")
                    decompiler_module = importlib.import_module("ghidra.app.decompiler")
                    decompiler_class = getattr(decompiler_module, "DecompInterface")
                    decompiler = decompiler_class()
                    if not decompiler.openProgram(program):
                        raise AnalysisError(
                            "Ghidra's decompiler could not open the firmware program"
                        )
                    results = decompiler.decompileFunction(
                        function,
                        _DECOMPILER_TIMEOUT_SECONDS,
                        self._pyghidra.task_monitor(_DECOMPILER_TIMEOUT_SECONDS),
                    )
                    if not results.decompileCompleted():
                        raise AnalysisError(
                            f"Ghidra decompilation failed: {results.getErrorMessage()}"
                        )
                    decompiled_function = results.getDecompiledFunction()
                    if decompiled_function is None:
                        raise AnalysisError("Ghidra returned no decompilation for the function")
                    return str(decompiled_function.getC())
            except AnalysisError:
                raise
            except self._external_errors as error:
                raise AnalysisError(f"Ghidra decompilation failed: {error}") from error
            finally:
                if decompiler is not None:
                    decompiler.dispose()

    def resolve_indirect(self, image: FirmwareImage) -> JsonObject:
        """Reconstruct bounded static references using only verified binary segments.

        Parameters
        ----------
        image : FirmwareImage
            Previously analyzed BIN image or target dump.

        Returns
        -------
        JsonObject
            Reconstructed addresses, provenance, coverage and truncation status.

        Raises
        ------
        AnalysisError
            If the snapshot, project or decompiler cannot be used safely.
        """
        artifacts = self._load_artifacts(image)
        if any(artifact.format != "bin" for artifact in artifacts.values()):
            raise AnalysisError("indirect analysis currently requires a binary image or dump")
        segments = self._load_segments(image, artifacts)
        if not segments:
            raise AnalysisError("firmware image contains no readable binary segments")
        digest = self._segments_digest(segments)
        with TemporaryDirectory(prefix="silicore-dataflow-") as directory, ExitStack() as stack:
            sources = []
            staged_paths: list[Path] = []
            for index, segment in enumerate(segments):
                path = Path(directory) / f"segment-{index:04d}.bin"
                self._copy_verified_range(
                    segment.artifact.path,
                    path,
                    segment.file_offset,
                    segment.size,
                    segment.digest,
                )
                staged_paths.append(path)
                source = stack.enter_context(path.open("rb"))

                def read(offset: int, size: int, source: BinaryIO = source) -> bytes:
                    source.seek(offset)
                    return bytes(source.read(size))

                sources.append((segment.start, segment.size, read))
            with self._lock:
                self._start_runtime()
                decompiler: Any | None = None
                try:
                    with self._program_context(image) as program:
                        self._validate_dataflow_blocks(program, segments)
                        decompiler_class = getattr(
                            importlib.import_module("ghidra.app.decompiler"), "DecompInterface"
                        )
                        decompiler = decompiler_class()
                        if not decompiler.openProgram(program):
                            raise AnalysisError("Ghidra's decompiler could not open the firmware")
                        pcode = importlib.import_module("ghidra.program.model.pcode")
                        byteorder: Literal["little", "big"] = (
                            "big" if program.getLanguage().isBigEndian() else "little"
                        )
                        snapshot = SnapshotReader(sources, byteorder)
                        scanner = GhidraDataflow(
                            program, decompiler, pcode, self._pyghidra.task_monitor, snapshot
                        )
                        result = scanner.scan()
                        self._validate_dataflow_blocks(program, segments)
                        for segment, path in zip(segments, staged_paths):
                            self._validate_loaded_segment(program, segment.start, segment.size)
                            self._validate_loaded_bytes(
                                program,
                                path,
                                segment.start,
                                segment.size,
                                expected_digest=segment.digest,
                            )
                    current, _ = firmware_input_identity(image)
                    if current != digest:
                        raise AnalysisError("firmware image changed during indirect analysis")
                    return result
                except AnalysisError:
                    raise
                except self._external_errors as error:
                    raise AnalysisError(f"Ghidra indirect analysis failed: {error}") from error
                finally:
                    if decompiler is not None:
                        decompiler.dispose()

    @staticmethod
    def _validate_dataflow_blocks(program: Any, segments: Sequence[_Segment]) -> None:
        expected = {(segment.start, segment.size) for segment in segments}
        space = program.getAddressFactory().getDefaultAddressSpace()
        for block in program.getMemory().getBlocks():
            if block.isInitialized() and (
                block.getStart().getAddressSpace() != space
                or (GhidraProvider._address(block.getStart()), int(block.getSize())) not in expected
            ):
                raise AnalysisError(
                    "Ghidra project contains initialized memory outside "
                    "the verified firmware segments"
                )

    @contextmanager
    def _program_context(self, image: FirmwareImage) -> Generator[Any, None, None]:
        input_digest = self._image_digest(image)
        try:
            current_digest, _ = firmware_input_identity(image)
        except FirmwareError as error:
            raise AnalysisError(f"cannot verify firmware analysis input: {error}") from error
        if current_digest != input_digest:
            raise AnalysisError("firmware manifest changed; reload the image before continuing")
        project_path = self._project_path(image, input_digest)
        try:
            with self._project_context(project_path) as project:
                with self._pyghidra.program_context(project, "/firmware") as program:
                    artifacts = self._load_artifacts(image)
                    if not any(artifact.format == "elf" for artifact in artifacts.values()):
                        segments = self._load_segments(image, artifacts)
                        for segment in segments:
                            self._validate_loaded_segment(program, segment.start, segment.size)
                            self._validate_loaded_bytes(
                                program,
                                segment.artifact.path,
                                segment.start,
                                segment.size,
                                segment.file_offset,
                                segment.digest,
                            )
                    yield program
        except FileNotFoundError as error:
            raise AnalysisError(
                f"firmware image {image.image_id} has no Ghidra project; run "
                f"`firmware analyze {image.image_id}` first"
            ) from error

    def _image_digest(self, image: FirmwareImage) -> str:
        artifacts = self._load_artifacts(image)
        elf_artifacts = [artifact for artifact in artifacts.values() if artifact.format == "elf"]
        if elf_artifacts:
            if len(elf_artifacts) != 1 or len(artifacts) != 1:
                raise AnalysisError("Ghidra analysis requires one unambiguous ELF artifact")
            return elf_artifacts[0].digest
        segments = self._load_segments(image, artifacts)
        if not segments:
            raise AnalysisError("firmware image contains no readable binary segments")
        return self._segments_digest(segments)

    @staticmethod
    def _project_path(image: FirmwareImage, input_digest: str) -> Path:
        return image.directory / "analysis" / "ghidra" / input_digest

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
        return self._language_choice(image)[0]

    def _language_choice(self, image: FirmwareImage) -> tuple[str, RawModel | None]:
        if self.language_id is not None:
            return self.language_id, None
        target = image.manifest.get("target")
        metadata_language = target.get("ghidra_language_id") if isinstance(target, dict) else None
        if metadata_language is not None:
            if not isinstance(metadata_language, str) or not _LANGUAGE_ID.fullmatch(
                metadata_language
            ):
                raise AnalysisError("invalid target.ghidra_language_id in firmware manifest")
            return metadata_language, None
        architecture = target.get("architecture") if isinstance(target, dict) else None
        variant_fact = target.get("architecture_variant") if isinstance(target, dict) else None
        if variant_fact is not None and not isinstance(variant_fact, dict):
            raise AnalysisError("invalid target.architecture_variant in firmware manifest")
        variant = variant_fact.get("value") if isinstance(variant_fact, dict) else None
        order = target.get("gdb_byte_order") if isinstance(target, dict) else None
        byte_order = order.get("value") if isinstance(order, dict) else None
        if isinstance(architecture, str) and byte_order == "little":
            name = architecture.strip().casefold()
            gdb_variant = _CORTEX_M_GDB_VARIANTS.get(name)
            probe_variant = variant.strip().casefold() if isinstance(variant, str) else None
            if variant is not None and probe_variant not in _CORTEX_M_PROBE_VARIANTS:
                raise AnalysisError(f"unrecognized architecture probe variant: {variant!r}")
            if probe_variant is not None and name != "arm" and gdb_variant != probe_variant:
                raise AnalysisError(
                    f"GDB architecture {architecture!r} conflicts with probe variant {variant!r}"
                )
            cortex_variant = probe_variant or gdb_variant
            if cortex_variant is not None:
                return f"ARM:LE:32:{_CORTEX_M_PROBE_VARIANTS[cortex_variant]}", None
            if name in _GDB_LITTLE_ENDIAN_LANGUAGES:
                return _GDB_LITTLE_ENDIAN_LANGUAGES[name], None
        if architecture is None and variant is None and byte_order is None:
            regions = image.manifest.get("regions")
            artifacts = image.manifest.get("artifacts")
            if (
                isinstance(regions, list)
                and len(regions) == 1
                and isinstance(regions[0], dict)
                and isinstance(regions[0].get("segments"), list)
                and len(regions[0]["segments"]) == 1
                and isinstance(artifacts, list)
                and len(artifacts) == 1
                and isinstance(artifacts[0], dict)
                and artifacts[0].get("format") == "bin"
            ):
                with staged_raw_binary(image) as (path, base, size, digest):
                    model = try_raw_model(image, path, base, size, digest)
                if model is not None:
                    languages = {
                        "cortex-m": "ARM:LE:32:Cortex",
                        "arm": "ARM:LE:32:v7",
                        "aarch64": "AARCH64:LE:64:v8A",
                        "riscv64": "RISCV:LE:64:default",
                    }
                    return languages[model.architecture], model
        detail = f" (target architecture: {architecture}, GDB byte order: {byte_order})"
        raise AnalysisError(
            "raw binary analysis requires a Ghidra language ID that specifies processor "
            "and byte order; the recorded GDB architecture and byte order are insufficient "
            f"for automatic selection{detail}. Use firmware architecture to select a model, "
            "use --ghidra-language, or provide target.ghidra_language_id"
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
        try:
            return firmware_segments_digest(
                (segment.start, segment.size, segment.digest) for segment in segments
            )
        except FirmwareError as error:
            raise AnalysisError(str(error)) from error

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
