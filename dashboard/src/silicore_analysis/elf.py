# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded ELF symbol and DWARF line evidence for a static address."""

from dataclasses import dataclass

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

MAX_ENTRIES = 100_000
MAX_MATCHES = 32
MAX_DEBUG_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class ElfLocation:
    """A DWARF file name and line, not authority to read a local file."""

    file: str
    line: int
    directory: str | None
    unit_offset: int

    def __post_init__(self) -> None:
        """Reject invalid serialized locations."""
        if (
            not isinstance(self.file, str)
            or not self.file
            or type(self.line) is not int
            or self.line < 1
            or (self.directory is not None and not isinstance(self.directory, str))
            or type(self.unit_offset) is not int
            or self.unit_offset < 0
        ):
            raise ValueError("invalid DWARF source location")


@dataclass(frozen=True)
class ElfAddressEvidence:
    """ELF metadata for an address with explicit coverage limitations."""

    symbols: tuple[str, ...]
    locations: tuple[ElfLocation, ...]
    limitations: tuple[str, ...]

    def __post_init__(self) -> None:
        """Validate a retained correlation."""
        if (
            not isinstance(self.symbols, tuple)
            or not all(isinstance(s, str) and s for s in self.symbols)
            or not isinstance(self.locations, tuple)
            or not all(isinstance(location, ElfLocation) for location in self.locations)
            or not isinstance(self.limitations, tuple)
            or not all(isinstance(item, str) and item for item in self.limitations)
        ):
            raise ValueError("invalid ELF address evidence")


def correlate_elf_address(elf: ELFFile, address: int) -> ElfAddressEvidence:
    """Map one address to bounded symbol and DWARF line intervals.

    Parameters
    ----------
    elf : ELFFile
        Open ELF, backed by an immutable verified snapshot.
    address : int
        Static instruction address in the ELF address space.

    Returns
    -------
    ElfAddressEvidence
        Matching symbols and line information with scan limitations.

    Raises
    ------
    ValueError
        If the address is invalid.
    """
    if type(address) is not int or address < 0:
        raise ValueError("address must be a non-negative integer")
    symbols: list[str] = []
    limitations: list[str] = []
    count = 0
    for section in elf.iter_sections():
        if not isinstance(section, SymbolTableSection):
            continue
        for symbol in section.iter_symbols():
            count += 1
            if count > MAX_ENTRIES:
                limitations.append("symbol scan reached its entry limit")
                break
            if symbol["st_info"]["type"] != "STT_FUNC" or not isinstance(symbol["st_shndx"], int):
                continue
            start = int(symbol["st_value"])
            if elf.header["e_machine"] in ("EM_ARM", 40):
                start &= ~1
            size = int(symbol["st_size"])
            if size > 0 and start <= address < start + size and symbol.name not in symbols:
                if symbol.name:
                    symbols.append(str(symbol.name))
                if len(symbols) == MAX_MATCHES:
                    limitations.append(
                        "symbol match limit reached; additional matches not inspected"
                    )
                    break
        if count > MAX_ENTRIES or len(symbols) == MAX_MATCHES:
            break
    if not symbols:
        limitations.append("no sized ELF function symbol covers the instruction")

    locations: list[ElfLocation] = []
    if not elf.has_dwarf_info(strict=True):
        limitations.append("ELF has no embedded DWARF debug information")
        return ElfAddressEvidence(tuple(symbols), (), tuple(limitations))
    debug_sections = [
        section
        for section in elf.iter_sections()
        if section.name.startswith((".debug_", ".zdebug_"))
    ]
    if any(
        section.name.startswith(".zdebug_") or section["sh_flags"] & 0x800
        for section in debug_sections
    ):
        limitations.append("compressed DWARF is not inspected")
        return ElfAddressEvidence(tuple(symbols), (), tuple(limitations))
    if sum(section["sh_size"] for section in debug_sections) > MAX_DEBUG_BYTES:
        limitations.append("DWARF exceeds the debug section size limit")
        return ElfAddressEvidence(tuple(symbols), (), tuple(limitations))
    count = 0
    truncated = False
    dwarf = elf.get_dwarf_info()
    for unit in dwarf.iter_CUs():
        count += 1
        if count > MAX_ENTRIES:
            limitations.append("DWARF compilation unit scan reached its entry limit")
            break
        program = dwarf.line_program_for_CU(unit)
        if program is None:
            continue
        previous = None
        for entry in program.get_entries():
            count += 1
            if count > MAX_ENTRIES:
                limitations.append("DWARF line scan reached its entry limit")
                truncated = True
                break
            state = entry.state
            if state is None:
                continue
            if previous is not None and previous.address <= address < state.address:
                index = int(previous.file) - (0 if program.header.version >= 5 else 1)
                files = program["file_entry"]
                if 0 <= index < len(files) and previous.line is not None and previous.line > 0:
                    name = files[index].name
                    filename = (
                        name.decode("utf-8", errors="replace")
                        if isinstance(name, bytes)
                        else str(name)
                    )
                    directory_index = int(files[index].dir_index)
                    directories = program["include_directory"]
                    if program.header.version >= 5:
                        directory = (
                            directories[directory_index]
                            if directory_index < len(directories)
                            else None
                        )
                    elif directory_index:
                        directory = (
                            directories[directory_index - 1]
                            if directory_index <= len(directories)
                            else None
                        )
                    else:
                        attribute = unit.get_top_DIE().attributes.get("DW_AT_comp_dir")
                        directory = attribute.value if attribute is not None else None
                    if isinstance(directory, bytes):
                        directory = directory.decode("utf-8", errors="replace")
                    if directory is not None and not isinstance(directory, str):
                        raise ValueError("invalid DWARF source directory")
                    candidate = ElfLocation(filename, int(previous.line), directory, unit.cu_offset)
                    if candidate not in locations:
                        if len(locations) == MAX_MATCHES:
                            limitations.append("DWARF location match limit reached")
                            truncated = True
                            break
                        locations.append(candidate)
            previous = None if state.end_sequence else state
        if truncated:
            break
    if not locations:
        limitations.append("no DWARF line interval covers the instruction")
    return ElfAddressEvidence(tuple(symbols), tuple(locations), tuple(limitations))
