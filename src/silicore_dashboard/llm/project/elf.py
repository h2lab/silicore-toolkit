# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded, read-only local analysis of the loaded project's transferred ELF executables."""

import hashlib
import io
import json
from collections.abc import Iterator
from pathlib import Path
import struct

from elftools.common.exceptions import ELFError
from elftools.elf.descriptions import describe_reloc_type
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.segments import Segment
from elftools.elf.sections import Section, Symbol, SymbolTableSection

from silicore_dashboard.audit import ProjectContext
from silicore_dashboard.llm.contracts import JsonObject, JsonValue
from .function import investigate

MAX_ELF_BYTES = 64 * 1024 * 1024
MAX_LISTED_EXECUTABLES = 16
MAX_ELF_PAGE_BYTES = 16 * 1024
MAX_FUNCTION_DISASSEMBLY_BYTES = 512
MAX_INVESTIGATED_FUNCTION_BYTES = 8192
MAX_INVESTIGATED_DISASSEMBLY_BYTES = 32 * 1024
MAX_SYMBOL_TABLES = 64
MAX_RELOCATION_SECTIONS = 64
MAX_MAPPED_SECTIONS_PER_SEGMENT = 32
_SECTION_FLAGS = {
    0x1: "SHF_WRITE",
    0x2: "SHF_ALLOC",
    0x4: "SHF_EXECINSTR",
    0x10: "SHF_MERGE",
    0x20: "SHF_STRINGS",
    0x40: "SHF_INFO_LINK",
    0x80: "SHF_LINK_ORDER",
    0x100: "SHF_OS_NONCONFORMING",
    0x200: "SHF_GROUP",
    0x400: "SHF_TLS",
    0x800: "SHF_COMPRESSED",
}
_SEGMENT_FLAGS = {0x4: "PF_R", 0x2: "PF_W", 0x1: "PF_X"}
_ANALYSIS_NOTE = (
    "Local analysis of the transferred build artifact; "
    "not evidence of what is running on the target."
)


class ElfError(ValueError):
    """An ELF analysis operation was refused or could not be completed."""


def _integer(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ElfError("malformed ELF numeric field")
    return value


def _signed_integer(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ElfError("malformed ELF numeric field")
    return value


def _hex(value: object) -> str:
    return f"0x{_integer(value):x}"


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
        self._selected: str | None = None

    @property
    def executables(self) -> tuple[str, ...]:
        """Return the project-relative paths of the analyzable executables."""
        return tuple(self._artifacts)

    @property
    def selected(self) -> str | None:
        """Return the explicitly selected executable, if one has been set."""
        return self._selected

    def select(self, file: str) -> str:
        """Select one transferred executable for subsequent ELF operations."""
        if file not in self._artifacts:
            available = ", ".join(self._artifacts)
            raise ElfError(f"file must be one of the transferred executables: {available}")
        self._selected = file
        return file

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
            if name == "investigate_function":
                function = arguments["function"]
                if not isinstance(function, str):
                    raise ElfError("function must be a string")
                root = self._investigation_disassemble(elf, path, function, arguments.get("table"))
                return investigate(
                    elf,
                    arguments,
                    root,
                    lambda name, table: self._investigation_disassemble(elf, path, name, table),
                )
            if name == "elf_inspect":
                return self._inspect(elf, path)
            if name == "elf_sections":
                offset, limit = arguments.get("offset"), arguments.get("limit")
                if (
                    isinstance(offset, bool)
                    or not isinstance(offset, int)
                    or isinstance(limit, bool)
                    or not isinstance(limit, int)
                ):
                    raise ElfError("section offset and limit must be integers")
                return self._sections(elf, path, offset, limit)
            if name == "elf_symbols":
                offset, limit = arguments.get("offset"), arguments.get("limit")
                if (
                    isinstance(offset, bool)
                    or not isinstance(offset, int)
                    or isinstance(limit, bool)
                    or not isinstance(limit, int)
                ):
                    raise ElfError("symbol offset and limit must be integers")
                return self._symbols(elf, path, arguments.get("table"), offset, limit)
            if name == "elf_symbol_lookup":
                symbol, table_name = arguments.get("symbol"), arguments.get("table")
                offset, limit = arguments.get("offset"), arguments.get("limit")
                if (
                    not isinstance(symbol, str)
                    or isinstance(offset, bool)
                    or not isinstance(offset, int)
                    or isinstance(limit, bool)
                    or not isinstance(limit, int)
                ):
                    raise ElfError("symbol name, offset or limit is invalid")
                return self._symbol_lookup(elf, path, symbol, table_name, offset, limit)
            if name == "elf_address_lookup":
                address, table_name = arguments.get("address"), arguments.get("table")
                offset, limit = arguments.get("offset"), arguments.get("limit")
                if (
                    isinstance(address, bool)
                    or not isinstance(address, int)
                    or isinstance(offset, bool)
                    or not isinstance(offset, int)
                    or isinstance(limit, bool)
                    or not isinstance(limit, int)
                ):
                    raise ElfError("address, offset or limit is invalid")
                return self._address_lookup(elf, path, address, table_name, offset, limit)
            if name == "elf_relocations":
                section_name = arguments.get("relocation_section")
                offset, limit = arguments.get("offset"), arguments.get("limit")
                if (
                    isinstance(offset, bool)
                    or not isinstance(offset, int)
                    or isinstance(limit, bool)
                    or not isinstance(limit, int)
                ):
                    raise ElfError("relocation offset or limit is invalid")
                return self._relocations(elf, path, section_name, offset, limit)
            if name == "elf_memory_map":
                offset, limit = arguments.get("offset"), arguments.get("limit")
                if (
                    isinstance(offset, bool)
                    or not isinstance(offset, int)
                    or isinstance(limit, bool)
                    or not isinstance(limit, int)
                ):
                    raise ElfError("segment offset or limit is invalid")
                return self._memory_map(elf, path, offset, limit)
            if name == "elf_function_disassemble":
                function, table_name = arguments.get("function"), arguments.get("table")
                offset, max_bytes = arguments.get("offset"), arguments.get("max_bytes")
                if (
                    not isinstance(function, str)
                    or isinstance(offset, bool)
                    or not isinstance(offset, int)
                    or isinstance(max_bytes, bool)
                    or not isinstance(max_bytes, int)
                ):
                    raise ElfError("function name, offset or byte limit is invalid")
                return self._function_disassemble(
                    elf, path, function, table_name, offset, max_bytes
                )
            raise ElfError(f"unknown ELF operation: {name}")
        except ElfError:
            raise
        except (ELFError, struct.error, ValueError, OverflowError) as error:
            raise ElfError(f"cannot analyze {path}: {error}") from error

    def _select(self, file: JsonValue) -> str:
        available = ", ".join(self._artifacts)
        if file is None:
            if self._selected is not None:
                return self._selected
            if len(self._artifacts) == 1:
                return next(iter(self._artifacts))
            raise ElfError(f"several executables were transferred; set file to one of: {available}")
        if not isinstance(file, str) or file not in self._artifacts:
            raise ElfError(f"file must be one of the transferred executables: {available}")
        return file

    def _open(self, file: JsonValue) -> tuple[ELFFile, str]:
        path = self._select(file)
        cached = self._cache.get(path)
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
        if cached is not None:
            return cached, path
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

    def _section(self, section: Section, index: int) -> JsonObject:
        header = section.header
        flags = _integer(header["sh_flags"])
        known_flags = 0
        flag_names: list[JsonValue] = []
        for mask, name in _SECTION_FLAGS.items():
            known_flags |= mask
            if flags & mask:
                flag_names.append(name)
        unknown_flags = flags & ~known_flags
        return {
            "index": index,
            "name": str(section.name),
            "type": _constant(header["sh_type"]),
            "address": _hex(header["sh_addr"]),
            "offset": _hex(header["sh_offset"]),
            "size": _hex(header["sh_size"]),
            "flags": flag_names,
            "flags_raw": _hex(flags),
            "unknown_flags": _hex(unknown_flags),
            "alignment": _integer(header["sh_addralign"]),
            "entry_size": _integer(header["sh_entsize"]),
            "link": _integer(header["sh_link"]),
            "info": _integer(header["sh_info"]),
        }

    def _symbol_tables(self, elf: ELFFile) -> list[tuple[int, SymbolTableSection]]:
        tables: list[tuple[int, SymbolTableSection]] = []
        for index, section in enumerate(elf.iter_sections()):
            if isinstance(section, SymbolTableSection):
                if len(tables) >= MAX_SYMBOL_TABLES:
                    raise ElfError(f"ELF contains more than {MAX_SYMBOL_TABLES} symbol tables")
                tables.append((index, section))
        return tables

    def _symbol(
        self, elf: ELFFile, table: SymbolTableSection, table_index: int, index: int
    ) -> JsonObject:
        return self._symbol_entry(elf, table, table_index, table.get_symbol(index), index)

    def _symbol_entry(
        self,
        elf: ELFFile,
        table: SymbolTableSection,
        table_index: int,
        symbol: Symbol,
        index: int | None,
    ) -> JsonObject:
        section_index = symbol["st_shndx"]
        if isinstance(section_index, int) and not isinstance(section_index, bool):
            if section_index >= elf.num_sections():
                raise ElfError("symbol references a section outside the ELF section table")
            section_name = (
                "SHN_UNDEF" if section_index == 0 else str(elf.get_section(section_index).name)
            )
        else:
            section_name = str(_constant(section_index))
        info, other = symbol["st_info"], symbol["st_other"]
        result: JsonObject = {
            "table": table.name,
            "table_section_index": table_index,
            "name": symbol.name,
            "value": _hex(symbol["st_value"]),
            "size": _integer(symbol["st_size"]),
            "type": _constant(info["type"]),
            "binding": _constant(info["bind"]),
            "visibility": _constant(other["visibility"]),
            "section": section_name,
        }
        if index is not None:
            result["index"] = index
        return result

    def _symbol_address(self, elf: ELFFile, symbol: Symbol) -> int:
        address = _integer(symbol["st_value"])
        if (
            elf.header["e_machine"] in ("EM_ARM", 40)
            and symbol["st_info"]["type"] == "STT_FUNC"
            and address & 1
        ):
            return address & ~1
        return address

    def _page_bounds(self, offset: int, limit: int, kind: str) -> tuple[int, int]:
        if offset < 0 or limit < 1:
            raise ElfError(f"{kind} offset must be non-negative and limit must be positive")
        return offset, min(offset + limit, 2**63 - 1)

    def _sections(self, elf: ELFFile, path: str, offset: int, limit: int) -> JsonObject:
        total = int(elf.num_sections())
        start, stop = self._page_bounds(offset, limit, "section")
        stop = min(stop, total)
        sections = [self._section(elf.get_section(index), index) for index in range(start, stop)]
        return self._page(path, offset, limit, total, "sections", sections)

    def _select_symbol_tables(
        self, elf: ELFFile, table_name: JsonValue
    ) -> list[tuple[int, SymbolTableSection]]:
        tables = self._symbol_tables(elf)
        if not tables:
            raise ElfError("ELF contains no symbol tables")
        if table_name is None:
            return tables
        if not isinstance(table_name, str):
            raise ElfError("symbol table must be a string")
        selected = [(index, table) for index, table in tables if table.name == table_name]
        if not selected:
            available = ", ".join(table.name for _, table in tables)
            raise ElfError(f"unknown symbol table {table_name}; available tables: {available}")
        return selected

    def _named_symbols(
        self, tables: list[tuple[int, SymbolTableSection]], name: str, *, substring: bool = False
    ) -> Iterator[tuple[int, SymbolTableSection, int, Symbol]]:
        for table_index, table in tables:
            for index in range(table.num_symbols()):
                symbol = table.get_symbol(index)
                matches = name in symbol.name if substring else symbol.name == name
                if matches:
                    yield table_index, table, index, symbol

    def _symbols(
        self, elf: ELFFile, path: str, table_name: JsonValue, offset: int, limit: int
    ) -> JsonObject:
        selected = self._select_symbol_tables(elf, table_name)
        start, requested_stop = self._page_bounds(offset, limit, "symbol")
        total = sum(table.num_symbols() for _, table in selected)
        stop = min(requested_stop, total)
        symbols: list[JsonObject] = []
        table_offset = 0
        for table_index, table in selected:
            table_count = table.num_symbols()
            local_start = max(start - table_offset, 0)
            local_stop = min(stop - table_offset, table_count)
            for symbol_index in range(local_start, local_stop):
                symbols.append(self._symbol(elf, table, table_index, symbol_index))
            table_offset += table_count
            if table_offset >= stop:
                break
        metadata: JsonObject = {
            "tables": [
                {"name": table.name, "section_index": index, "symbol_count": table.num_symbols()}
                for index, table in selected
            ],
        }
        return self._page(path, offset, limit, total, "symbols", symbols, metadata=metadata)

    def _address_lookup(
        self, elf: ELFFile, path: str, address: int, table_name: JsonValue, offset: int, limit: int
    ) -> JsonObject:
        selected = self._select_symbol_tables(elf, table_name)
        start, stop = self._page_bounds(offset, limit, "symbol")
        sections: list[tuple[int, Section]] = []
        for index, section in enumerate(elf.iter_sections()):
            section_flags = _integer(section["sh_flags"])
            section_address = _integer(section["sh_addr"])
            section_size = _integer(section["sh_size"])
            if (
                section_flags & 0x2
                and section_size
                and section_address <= address < section_address + section_size
            ):
                if len(sections) >= 64:
                    raise ElfError("address overlaps too many allocated sections to report safely")
                sections.append((index, section))
        section_indices = {index for index, _ in sections}
        if not section_indices:
            unmapped_metadata: JsonObject = {
                "address": _hex(address),
                "mapped_sections": [],
                "tables": [
                    {"name": table.name, "section_index": index} for index, table in selected
                ],
            }
            return self._page(path, offset, limit, 0, "symbols", [], metadata=unmapped_metadata)
        best: dict[tuple[int, int], int] = {}
        for table_index, table in selected:
            for symbol_index in range(table.num_symbols()):
                symbol = table.get_symbol(symbol_index)
                section_index = symbol["st_shndx"]
                symbol_type = symbol["st_info"]["type"]
                if (
                    not symbol.name
                    or symbol_type in ("STT_SECTION", "STT_FILE")
                    or isinstance(section_index, bool)
                    or not isinstance(section_index, int)
                    or section_index not in section_indices
                ):
                    continue
                symbol_address = self._symbol_address(elf, symbol)
                if symbol_address <= address:
                    key = (table_index, section_index)
                    if symbol_address > best.get(key, -1):
                        best[key] = symbol_address
        symbols: list[JsonObject] = []
        total = 0
        for table_index, table in selected:
            for symbol_index in range(table.num_symbols()):
                symbol = table.get_symbol(symbol_index)
                section_index = symbol["st_shndx"]
                if (
                    not symbol.name
                    or symbol["st_info"]["type"] in ("STT_SECTION", "STT_FILE")
                    or isinstance(section_index, bool)
                    or not isinstance(section_index, int)
                ):
                    continue
                symbol_address = self._symbol_address(elf, symbol)
                if best.get((table_index, section_index)) != symbol_address:
                    continue
                if start <= total < stop:
                    entry = self._symbol_entry(elf, table, table_index, symbol, symbol_index)
                    entry["match"] = (
                        "exact"
                        if _integer(symbol["st_value"]) == address or symbol_address == address
                        else "nearest_preceding"
                    )
                    entry["offset_from_symbol"] = address - symbol_address
                    entry["covers_address"] = _integer(
                        symbol["st_size"]
                    ) > 0 and address < symbol_address + _integer(symbol["st_size"])
                    symbols.append(entry)
                total += 1
        metadata: JsonObject = {
            "address": _hex(address),
            "mapped_sections": [self._section(section, index) for index, section in sections],
            "tables": [{"name": table.name, "section_index": index} for index, table in selected],
        }
        return self._page(path, offset, limit, total, "symbols", symbols, metadata=metadata)

    def _relocations(
        self, elf: ELFFile, path: str, section_name: JsonValue, offset: int, limit: int
    ) -> JsonObject:
        relocation_sections = [
            (index, section)
            for index, section in enumerate(elf.iter_sections())
            if isinstance(section, RelocationSection)
        ]
        if len(relocation_sections) > MAX_RELOCATION_SECTIONS:
            raise ElfError(f"ELF contains more than {MAX_RELOCATION_SECTIONS} relocation sections")
        if section_name is not None:
            if not isinstance(section_name, str):
                raise ElfError("relocation section must be a string")
            selected = [
                (index, section)
                for index, section in relocation_sections
                if section.name == section_name
            ]
            if not selected:
                available = ", ".join(section.name for _, section in relocation_sections)
                raise ElfError(
                    f"unknown relocation section {section_name}; available sections: {available}"
                )
        else:
            selected = relocation_sections

        details: list[tuple[int, RelocationSection, int, SymbolTableSection, JsonObject]] = []
        for section_index, section in selected:
            symbol_table_index = _integer(section["sh_link"])
            if symbol_table_index >= elf.num_sections():
                raise ElfError("relocation section links outside the ELF section table")
            symbol_table = elf.get_section(symbol_table_index)
            if not isinstance(symbol_table, SymbolTableSection):
                raise ElfError("relocation section does not link to a symbol table")
            target_index = _integer(section["sh_info"])
            if target_index >= elf.num_sections():
                raise ElfError("relocation section targets outside the ELF section table")
            target_section: JsonObject | None = None
            if target_index:
                target = elf.get_section(target_index)
                target_section = {"index": target_index, "name": target.name}
            section_metadata: JsonObject = {
                "name": section.name,
                "section_index": section_index,
                "format": "RELA" if section.is_RELA() else "REL",
                "target_section": target_section,
                "symbol_table": {
                    "name": symbol_table.name,
                    "section_index": symbol_table_index,
                },
                "relocation_count": section.num_relocations(),
            }
            details.append(
                (section_index, section, symbol_table_index, symbol_table, section_metadata)
            )

        start, requested_stop = self._page_bounds(offset, limit, "relocation")
        total = sum(section.num_relocations() for _, section, _, _, _ in details)
        stop = min(requested_stop, total)
        relocations: list[JsonObject] = []
        section_offset = 0
        for section_index, section, symbol_table_index, symbol_table, section_metadata in details:
            section_count = section.num_relocations()
            local_start = max(start - section_offset, 0)
            local_stop = min(stop - section_offset, section_count)
            for relocation_index in range(local_start, local_stop):
                relocation = section.get_relocation(relocation_index)
                symbol_index = _integer(relocation["r_info_sym"])
                if symbol_index >= symbol_table.num_symbols():
                    raise ElfError("relocation references a symbol outside its linked table")
                symbol = (
                    None
                    if symbol_index == 0
                    else self._symbol_entry(
                        elf,
                        symbol_table,
                        symbol_table_index,
                        symbol_table.get_symbol(symbol_index),
                        symbol_index,
                    )
                )
                relocation_type = _integer(relocation["r_info_type"])
                is_rela = relocation.is_RELA()
                addend = _signed_integer(relocation["r_addend"]) if is_rela else None
                target_section_value = section_metadata["target_section"]
                relocations.append(
                    {
                        "relocation_section": section.name,
                        "relocation_section_index": section_index,
                        "target_section": target_section_value,
                        "format": "RELA" if is_rela else "REL",
                        "offset": _hex(relocation["r_offset"]),
                        "type": describe_reloc_type(relocation_type, elf),
                        "type_id": relocation_type,
                        "symbol_index": symbol_index,
                        "symbol": symbol,
                        "addend": addend,
                        "addend_kind": "explicit" if is_rela else "implicit",
                    }
                )
            section_offset += section_count
            if section_offset >= stop:
                break
        metadata: JsonObject = {
            "relocation_sections": [section_metadata for *_, section_metadata in details],
        }
        return self._page(path, offset, limit, total, "relocations", relocations, metadata=metadata)

    def _memory_map(self, elf: ELFFile, path: str, offset: int, limit: int) -> JsonObject:
        total = int(elf.num_segments())
        start, requested_stop = self._page_bounds(offset, limit, "segment")
        stop = min(requested_stop, total)
        segments = [
            self._segment(elf, path, index, elf.get_segment(index)) for index in range(start, stop)
        ]
        return self._page(path, offset, limit, total, "segments", segments)

    def _segment(self, elf: ELFFile, path: str, index: int, segment: Segment) -> JsonObject:
        segment_type = _constant(segment["p_type"])
        loadable = segment_type == "PT_LOAD"
        file_offset = _integer(segment["p_offset"])
        file_size = _integer(segment["p_filesz"])
        memory_size = _integer(segment["p_memsz"])
        if file_offset + file_size > self._artifacts[path].size:
            raise ElfError("segment file range extends beyond the transferred ELF artifact")
        if loadable and file_size > memory_size:
            raise ElfError("loadable segment file size exceeds its memory size")

        flags = _integer(segment["p_flags"])
        known_flags = 0
        flag_names: list[JsonValue] = []
        for mask, name in _SEGMENT_FLAGS.items():
            known_flags |= mask
            if flags & mask:
                flag_names.append(name)
        section_mappings: list[JsonValue] = []
        section_count = 0
        for section_index, section in enumerate(elf.iter_sections()):
            if not segment.section_in_segment(section):
                continue
            section_count += 1
            if len(section_mappings) >= MAX_MAPPED_SECTIONS_PER_SEGMENT:
                continue
            section_flags = _integer(section["sh_flags"])
            section_address = _integer(section["sh_addr"])
            section_offset = _integer(section["sh_offset"])
            section_is_memory_only = section["sh_type"] == "SHT_NOBITS"
            virtual_offset: str | None = None
            if loadable and section_flags & 0x2:
                segment_address = _integer(segment["p_vaddr"])
                if section_address < segment_address:
                    raise ElfError("allocated section starts before its containing load segment")
                virtual_offset = _hex(section_address - segment_address)
            segment_file_offset: str | None = None
            if not section_is_memory_only:
                if section_offset < file_offset:
                    raise ElfError("section starts before its containing segment in the ELF file")
                segment_file_offset = _hex(section_offset - file_offset)
            section_mappings.append(
                {
                    "index": section_index,
                    "name": section.name,
                    "type": _constant(section["sh_type"]),
                    "file_offset": segment_file_offset,
                    "virtual_offset": virtual_offset,
                    "size": _hex(section["sh_size"]),
                    "mapping": "memory_only" if section_is_memory_only else "file_backed",
                }
            )
        return {
            "index": index,
            "type": segment_type,
            "loadable": loadable,
            "flags": flag_names,
            "flags_raw": _hex(flags),
            "unknown_flags": _hex(flags & ~known_flags),
            "file_offset": _hex(file_offset),
            "file_size": _hex(file_size),
            "virtual_address": _hex(segment["p_vaddr"]),
            "physical_address": _hex(segment["p_paddr"]),
            "memory_size": _hex(memory_size),
            "zero_fill_size": _hex(memory_size - file_size) if loadable else None,
            "alignment": _integer(segment["p_align"]),
            "sections": section_mappings,
            "section_count": section_count,
            "sections_truncated": section_count > len(section_mappings),
        }

    def _symbol_lookup(
        self,
        elf: ELFFile,
        path: str,
        symbol_name: str,
        table_name: JsonValue,
        offset: int,
        limit: int,
    ) -> JsonObject:
        if not symbol_name.strip():
            raise ElfError("symbol name must not be empty")
        selected = self._select_symbol_tables(elf, table_name)
        start, requested_stop = self._page_bounds(offset, limit, "symbol")
        matches: list[JsonObject] = []
        total = 0
        for table_index, table, _, symbol in self._named_symbols(
            selected, symbol_name, substring=True
        ):
            if start <= total < requested_stop:
                matches.append(self._symbol_entry(elf, table, table_index, symbol, None))
            total += 1
        metadata: JsonObject = {
            "symbol": symbol_name,
            "tables": [{"name": table.name, "section_index": index} for index, table in selected],
        }
        return self._page(path, offset, limit, total, "matches", matches, metadata=metadata)

    def _investigation_disassemble(
        self, elf: ELFFile, path: str, function: str, table: JsonValue
    ) -> JsonObject:
        """Combine ordinary disassembly pages without claiming truncated code is complete."""
        result = self._function_disassemble(
            elf, path, function, table, 0, MAX_FUNCTION_DISASSEMBLY_BYTES
        )
        instructions = result["instructions"]
        if not isinstance(instructions, list):
            raise ElfError("invalid function disassembly instruction list")
        decoded = result["decoded_bytes"]
        if not isinstance(decoded, int):
            raise ElfError("invalid function disassembly byte count")
        while result["has_more"] and decoded < MAX_INVESTIGATED_FUNCTION_BYTES:
            offset = result["next_offset"]
            if not isinstance(offset, int) or offset <= 0:
                break
            page = self._function_disassemble(
                elf,
                path,
                function,
                table,
                offset,
                min(MAX_FUNCTION_DISASSEMBLY_BYTES, MAX_INVESTIGATED_FUNCTION_BYTES - decoded),
            )
            additions, count = page["instructions"], page["decoded_bytes"]
            if not isinstance(additions, list) or not isinstance(count, int):
                raise ElfError("invalid function disassembly page")
            if (
                len(json.dumps([*instructions, *additions], ensure_ascii=True).encode("ascii"))
                > MAX_INVESTIGATED_DISASSEMBLY_BYTES
            ):
                result["response_limited"] = True
                break
            instructions.extend(additions)
            decoded += count
            for key in (
                "complete",
                "has_more",
                "next_offset",
                "byte_limited",
                "response_limited",
                "undecoded_bytes",
            ):
                result[key] = page[key]
            if count == 0:
                break
        result["instructions"] = instructions
        undecoded = result["undecoded_bytes"]
        if not isinstance(undecoded, int):
            raise ElfError("invalid undecoded function byte count")
        result["bytes_read"] = decoded + undecoded
        result["decoded_bytes"] = decoded
        result["max_bytes"] = MAX_INVESTIGATED_FUNCTION_BYTES
        return result

    def _function_disassemble(
        self,
        elf: ELFFile,
        path: str,
        function_name: str,
        table_name: JsonValue,
        byte_offset: int,
        max_bytes: int,
    ) -> JsonObject:
        if not function_name.strip():
            raise ElfError("function name must not be empty")
        if byte_offset < 0 or max_bytes < 1 or max_bytes > MAX_FUNCTION_DISASSEMBLY_BYTES:
            raise ElfError(
                f"function offset must be non-negative and max_bytes must be 1-"
                f"{MAX_FUNCTION_DISASSEMBLY_BYTES}"
            )
        selected = self._select_symbol_tables(elf, table_name)
        candidate: tuple[int, SymbolTableSection, int, Symbol] | None = None
        identity: tuple[int, int] | None = None
        saw_function_symbol = False
        for match in self._named_symbols(selected, function_name):
            symbol = match[3]
            if symbol["st_info"]["type"] != "STT_FUNC":
                continue
            saw_function_symbol = True
            section_index = symbol["st_shndx"]
            if (
                isinstance(section_index, bool)
                or not isinstance(section_index, int)
                or section_index <= 0
                or section_index >= elf.num_sections()
            ):
                continue
            key = (self._symbol_address(elf, symbol), section_index)
            if identity is not None and key != identity:
                raise ElfError(
                    f"multiple function definitions named {function_name}; select a symbol table"
                )
            identity = key
            if candidate is None:
                candidate = match
            elif _integer(symbol["st_size"]) > _integer(candidate[3]["st_size"]):
                candidate = match
        if candidate is None:
            if saw_function_symbol:
                raise ElfError(f"function {function_name} has no defined executable section")
            raise ElfError(f"no defined function named {function_name}")
        _, table, _, symbol = candidate
        section_index = symbol["st_shndx"]
        if not isinstance(section_index, int) or isinstance(section_index, bool):
            raise ElfError(f"function {function_name} has no defined section")
        section = elf.get_section(section_index)
        section_flags = _integer(section["sh_flags"])
        if section["sh_type"] == "SHT_NOBITS" or not section_flags & 0x4:
            raise ElfError(f"function {function_name} is not in an executable file-backed section")
        if section_flags & 0x800:
            raise ElfError(f"function {function_name} is in a compressed section")
        raw_address = _integer(symbol["st_value"])
        thumb = elf.header["e_machine"] in ("EM_ARM", 40) and bool(raw_address & 1)
        address = self._symbol_address(elf, symbol)
        section_address = _integer(section["sh_addr"])
        section_size = _integer(section["sh_size"])
        function_size = _integer(symbol["st_size"])
        section_end = section_address + section_size
        if function_size == 0:
            raise ElfError(f"function {function_name} has no recorded size")
        if not section_address <= address < section_end or address + function_size > section_end:
            raise ElfError(f"function {function_name} lies outside its executable section")
        if byte_offset >= function_size:
            raise ElfError("function offset is past the recorded function size")
        if thumb and byte_offset % 2:
            raise ElfError("Thumb function offset must be halfword-aligned")
        data_offset = address - section_address + byte_offset
        byte_count = min(max_bytes, function_size - byte_offset)
        data = section.data()[data_offset : data_offset + byte_count]
        if len(data) != byte_count:
            raise ElfError(f"cannot read the full byte range of function {function_name}")
        result = self._disassemble_function_bytes(
            elf,
            path,
            function_name,
            table.name,
            section.name,
            address + byte_offset,
            function_size,
            byte_offset,
            data,
            max_bytes,
            thumb,
        )
        return result

    def _disassemble_function_bytes(
        self,
        elf: ELFFile,
        path: str,
        function_name: str,
        table_name: str,
        section_name: str,
        address: int,
        function_size: int,
        byte_offset: int,
        data: bytes,
        max_bytes: int,
        thumb: bool,
    ) -> JsonObject:
        try:
            import capstone  # type: ignore[import-untyped]
        except ImportError as error:
            raise ElfError(
                "Capstone is unavailable; reinstall silicore-toolkit and its dependencies"
            ) from error
        machine = elf.header["e_machine"]
        endian_mode = 0 if elf.little_endian else capstone.CS_MODE_BIG_ENDIAN
        if machine in ("EM_ARM", 40):
            architecture = capstone.CS_ARCH_ARM
            mode = (capstone.CS_MODE_THUMB if thumb else capstone.CS_MODE_ARM) | endian_mode
            architecture_name = "ARM Thumb" if thumb else "ARM"
        elif machine in ("EM_AARCH64", 183):
            architecture = capstone.CS_ARCH_ARM64
            mode = endian_mode
            architecture_name = "AArch64"
        elif machine in ("EM_X86_64", 62):
            architecture = capstone.CS_ARCH_X86
            mode = capstone.CS_MODE_64
            architecture_name = "x86-64"
        elif machine in ("EM_386", 3):
            architecture = capstone.CS_ARCH_X86
            mode = capstone.CS_MODE_32
            architecture_name = "x86"
        elif machine in ("EM_RISCV", 243) and elf.little_endian:
            architecture = capstone.CS_ARCH_RISCV
            mode = capstone.CS_MODE_RISCV64 if elf.elfclass == 64 else capstone.CS_MODE_RISCV32
            architecture_name = f"RISC-V {elf.elfclass}"
        else:
            raise ElfError(f"unsupported ELF machine for disassembly: {machine}")
        instructions: list[JsonValue] = []
        decoded = 0
        response_limited = False
        try:
            decoder = capstone.Cs(architecture, mode)
            for instruction in decoder.disasm(data, address):
                size = int(instruction.size)
                if size < 1 or decoded + size > len(data):
                    raise ElfError("Capstone returned an invalid instruction size")
                raw = bytes(instruction.bytes)
                instructions.append(
                    {
                        "address": _hex(int(instruction.address)),
                        "bytes": raw.hex(),
                        "mnemonic": str(instruction.mnemonic),
                        "operands": str(instruction.op_str),
                    }
                )
                decoded += size
                candidate = self._disassembly_result(
                    path,
                    function_name,
                    table_name,
                    section_name,
                    architecture_name,
                    address - byte_offset,
                    function_size,
                    byte_offset,
                    len(data),
                    max_bytes,
                    decoded,
                    instructions,
                    response_limited,
                )
                if (
                    len(json.dumps(candidate, ensure_ascii=True).encode("utf-8"))
                    > MAX_ELF_PAGE_BYTES
                ):
                    instructions.pop()
                    decoded -= size
                    if not instructions:
                        raise ElfError(
                            "one disassembled instruction exceeds the "
                            f"{MAX_ELF_PAGE_BYTES}-byte result limit"
                        )
                    response_limited = True
                    break
        except capstone.CsError as error:
            raise ElfError(f"function disassembly failed: {error}") from error
        return self._disassembly_result(
            path,
            function_name,
            table_name,
            section_name,
            architecture_name,
            address - byte_offset,
            function_size,
            byte_offset,
            len(data),
            max_bytes,
            decoded,
            instructions,
            response_limited,
        )

    def _disassembly_result(
        self,
        path: str,
        function_name: str,
        table_name: str,
        section_name: str,
        architecture: str,
        function_address: int,
        function_size: int,
        byte_offset: int,
        bytes_read: int,
        max_bytes: int,
        decoded: int,
        instructions: list[JsonValue],
        response_limited: bool,
    ) -> JsonObject:
        byte_limited = byte_offset + bytes_read < function_size
        has_more = byte_limited or response_limited
        next_offset = byte_offset + decoded if has_more and decoded else None
        return {
            "file": path,
            "function": function_name,
            "table": table_name,
            "section": section_name,
            "architecture": architecture,
            "address": _hex(function_address),
            "function_size": function_size,
            "byte_offset": byte_offset,
            "max_bytes": max_bytes,
            "bytes_read": bytes_read,
            "decoded_bytes": decoded,
            "undecoded_bytes": bytes_read - decoded,
            "instructions": instructions,
            "complete": not has_more and decoded == bytes_read,
            "has_more": has_more,
            "next_offset": next_offset,
            "byte_limited": byte_limited,
            "response_limited": response_limited,
            "note": _ANALYSIS_NOTE,
        }

    def _page(
        self,
        path: str,
        offset: int,
        limit: int,
        total: int,
        key: str,
        items: list[JsonObject],
        *,
        metadata: JsonObject | None = None,
    ) -> JsonObject:
        selected: list[JsonValue] = []
        page: JsonObject = {
            "file": path,
            "offset": offset,
            "limit": limit,
            "total": total,
            key: selected,
            "has_more": offset < total,
            "byte_limited": False,
            "note": _ANALYSIS_NOTE,
        }
        if metadata is not None:
            page.update(metadata)
        if len(json.dumps(page, ensure_ascii=True).encode("utf-8")) > MAX_ELF_PAGE_BYTES:
            raise ElfError(f"ELF {key} page metadata exceeds the {MAX_ELF_PAGE_BYTES}-byte limit")
        for item in items:
            selected.append(item)
            page["has_more"] = offset + len(selected) < total
            if len(json.dumps(page, ensure_ascii=True).encode("utf-8")) > MAX_ELF_PAGE_BYTES:
                selected.pop()
                if not selected:
                    raise ElfError(
                        f"one ELF {key} item exceeds the {MAX_ELF_PAGE_BYTES}-byte page limit"
                    )
                page["has_more"] = True
                page["byte_limited"] = True
                break
        return page
