# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Camelot-specific static input and operation classification."""

from dataclasses import dataclass

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from .model import InputSourceKind, SensitiveOperationKind

_PRIVILEGED_CALLS = frozenset({"send_ipc", "get_process_handle"})
_PRIVILEGED_PREFIXES = ("__sys_", "sysgate_")
_MAX_SECTIONS = 4096
_MAX_SYMBOLS = 100_000


@dataclass(frozen=True)
class ExchangeArea:
    """Bounds of one exchange section corroborated by ELF linker symbols."""

    start: int
    end: int


@dataclass(frozen=True)
class ExchangeBuildComparison:
    """Observed task RAM and configured exchange size compared with ELF bounds."""

    ram_start: int
    ram_end: int
    configured_size: int
    starts_at_ram: bool
    fits_in_ram: bool
    matches_configured_size: bool


def _build_integer(value: object, label: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{label} must be a non-negative integer")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        try:
            number = int(value, 0)
        except ValueError as error:
            raise ValueError(f"{label} must be a non-negative integer") from error
    else:
        raise ValueError(f"{label} must be a non-negative integer")
    if not 0 <= number < 1 << 64:
        raise ValueError(f"{label} is outside the supported address domain")
    return number


def compare_exchange_to_build(
    area: ExchangeArea, layout: object, config: object, task: str
) -> ExchangeBuildComparison:
    """Compare ELF bounds with one explicitly selected task and kernel configuration.

    Parameters
    ----------
    area : ExchangeArea
        Bounds obtained from the selected ELF.
    layout : object
        Decoded Camelot layout JSON.
    config : object
        Decoded generated kernel configuration JSON.
    task : str
        Exact task name selected from the layout; no component mapping is inferred.

    Returns
    -------
    ExchangeBuildComparison
        Independent comparisons, including mismatches.

    Raises
    ------
    ValueError
        If the selected region or configuration is missing, ambiguous or malformed.
    """
    if not task.strip() or len(task) > 256:
        raise ValueError("layout task name must contain 1 to 256 characters")
    if not isinstance(layout, dict) or not isinstance(layout.get("regions"), list):
        raise ValueError("Camelot layout must contain a regions array")
    regions = layout["regions"]
    if len(regions) > 100_000:
        raise ValueError("Camelot layout exceeds the region limit")
    if any(
        not isinstance(item, dict)
        or not isinstance(item.get("name"), str)
        or not isinstance(item.get("type"), str)
        for item in regions
    ):
        raise ValueError("Camelot layout contains an invalid region")
    selected = [item for item in regions if item["name"] == task and item["type"] == "ram"]
    if len(selected) != 1:
        raise ValueError("selected task must have exactly one RAM region in the layout")
    region = selected[0]
    start = _build_integer(region.get("start_address"), "RAM start")
    size = _build_integer(region.get("size"), "RAM size")
    if size == 0 or start + size > 1 << 64:
        raise ValueError("selected RAM region has invalid bounds")
    if not isinstance(config, dict):
        raise ValueError("Camelot kernel configuration must be an object")
    configured_size = _build_integer(
        config.get("CONFIG_SVC_EXCHANGE_AREA_LEN"), "configured exchange size"
    )
    if configured_size == 0:
        raise ValueError("configured exchange size must be positive")
    return ExchangeBuildComparison(
        start,
        start + size,
        configured_size,
        area.start == start,
        start <= area.start < area.end <= start + size,
        area.end - area.start == configured_size,
    )


def exchange_area_from_elf(elf: ELFFile) -> ExchangeArea:
    """Find exchange bounds in an executable ELF with consistent linker metadata.

    Parameters
    ----------
    elf : ELFFile
        Open executable backed by a verified immutable ELF snapshot.

    Returns
    -------
    ExchangeArea
        Half-open bounds observed in the section and linker symbols.

    Raises
    ------
    ValueError
        If the ELF lacks unambiguous and consistent exchange metadata, or the
        bounded scan cannot establish that the metadata is unambiguous.
    """
    if elf.header["e_type"] != "ET_EXEC":
        raise ValueError("exchange area requires an executable ELF with fixed addresses")
    if elf.num_sections() > _MAX_SECTIONS:
        raise ValueError("exchange area section scan exceeded its limit")
    sections = [
        (index, section)
        for index, section in enumerate(elf.iter_sections())
        if section.name == ".svcexchange"
    ]
    if len(sections) != 1:
        raise ValueError("ELF must contain exactly one .svcexchange section")
    section_index, section = sections[0]
    start, size, flags = (
        int(section["sh_addr"]),
        int(section["sh_size"]),
        int(section["sh_flags"]),
    )
    if size <= 0 or flags & 0x3 != 0x3 or start + size > 1 << elf.elfclass:
        raise ValueError("ELF exchange section has invalid bounds or is not allocated writable")

    bounds: dict[str, set[int]] = {"_s_svcexchange": set(), "_e_svcexchange": set()}
    count = 0
    for table in elf.iter_sections():
        if not isinstance(table, SymbolTableSection):
            continue
        for symbol in table.iter_symbols():
            count += 1
            if count > _MAX_SYMBOLS:
                raise ValueError("exchange area symbol scan exceeded its limit")
            if symbol.name not in bounds or symbol["st_shndx"] == "SHN_UNDEF":
                continue
            if symbol["st_shndx"] not in (section_index, "SHN_ABS"):
                raise ValueError("ELF exchange symbol belongs to another section")
            bounds[symbol.name].add(int(symbol["st_value"]))
    if bounds["_s_svcexchange"] != {start} or bounds["_e_svcexchange"] != {start + size}:
        raise ValueError("ELF exchange symbols are missing, ambiguous or disagree with the section")
    return ExchangeArea(start, start + size)


def classify_call(name: str) -> tuple[InputSourceKind | None, tuple[SensitiveOperationKind, ...]]:
    """Classify a normalized Camelot API basename.

    Parameters
    ----------
    name : str
        Lowercase, unqualified API name.

    Returns
    -------
    tuple[InputSourceKind or None, tuple[SensitiveOperationKind, ...]]
        Input and operation candidates, without asserting an OS identity,
        execution, payload origin or attacker control.
    """
    source: InputSourceKind | None = "kernel_exchange" if name == "copy_from_kernel" else None
    operations: tuple[SensitiveOperationKind, ...] = ()
    if name in _PRIVILEGED_CALLS or name.startswith(_PRIVILEGED_PREFIXES):
        operations = ("privileged_call",)
    return source, operations
