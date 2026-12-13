# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Shared bounds and explicit verdict rules for firmware identity verification.

The verdict describes how far the firmware observed on the target could be
proven identical to the ELF artifacts loaded in GDB. It never conflates the
integrity of a local ELF file (its SHA-256 digest) with the identity of the
firmware actually present on the target: only bytes read back from the target
and compared with the artifact contribute to a match.
"""

from dataclasses import dataclass
from enum import StrEnum, auto, unique

MAX_FIRMWARE_ELF_FILES = 8
MAX_FIRMWARE_ELF_BYTES = 64 * 1024 * 1024
MAX_FIRMWARE_REGIONS_PER_ELF = 32
MAX_FIRMWARE_COMPARE_BYTES = 4 * 1024 * 1024
MAX_FIRMWARE_SYMBOL_CHECKS = 8
FIRMWARE_COMPARE_CHUNK_BYTES = 1024


@unique
class FirmwareIdentityVerdict(StrEnum):
    """Explicit outcome of one firmware identity verification."""

    CONFIRMED = auto()
    PARTIAL = auto()
    DIVERGENT = auto()
    UNVERIFIABLE = auto()


@dataclass(frozen=True)
class RegionOutcome:
    """Comparison outcome of one loadable ELF region against target memory.

    Parameters
    ----------
    total_bytes : int
        Size of the region's file-backed content in the ELF artifact.
    compared_bytes : int
        Number of leading bytes actually read back and compared.
    diverged : bool
        Whether any compared byte differed from the artifact.
    """

    total_bytes: int
    compared_bytes: int
    diverged: bool

    def __post_init__(self) -> None:
        """Validate that the outcome counters form a consistent comparison.

        Raises
        ------
        ValueError
            If a counter is negative or more bytes were compared than exist.
        """
        if self.total_bytes < 0 or not 0 <= self.compared_bytes <= self.total_bytes:
            raise ValueError("region outcome byte counters are inconsistent")


def compute_verdict(
    regions: tuple[RegionOutcome, ...],
    symbol_mismatches: int,
    symbols_checked: int,
) -> tuple[FirmwareIdentityVerdict, tuple[str, ...]]:
    """Derive the explicit identity verdict from region and symbol evidence.

    Parameters
    ----------
    regions : tuple[RegionOutcome, ...]
        Outcome of every loadable region the check attempted to compare.
    symbol_mismatches : int
        Number of sampled symbols whose GDB-resolved address disagrees with
        the ELF symbol table.
    symbols_checked : int
        Number of sampled symbols that were resolved and compared.

    Returns
    -------
    tuple[FirmwareIdentityVerdict, tuple[str, ...]]
        The verdict and its explicit reasons. ``CONFIRMED`` covers only the
        verified regions: every loadable region was fully compared and
        matched. ``PARTIAL`` means everything compared matched but some
        content remains unverified. ``DIVERGENT`` means observed target bytes
        or symbol addresses contradict the artifacts. ``UNVERIFIABLE`` means
        no byte could be compared at all.

    Raises
    ------
    ValueError
        If the symbol counters are negative or inconsistent.
    """
    if not 0 <= symbol_mismatches <= symbols_checked:
        raise ValueError("symbol check counters are inconsistent")
    compared = sum(region.compared_bytes for region in regions)
    total = sum(region.total_bytes for region in regions)
    reasons: list[str] = []
    diverged_regions = sum(1 for region in regions if region.diverged)
    if diverged_regions or symbol_mismatches:
        if diverged_regions:
            reasons.append(
                f"{diverged_regions} region(s) contain bytes that differ from the ELF artifact"
            )
        if symbol_mismatches:
            reasons.append(
                f"{symbol_mismatches} of {symbols_checked} checked symbol address(es) "
                "disagree with the loaded ELF symbol table"
            )
        return FirmwareIdentityVerdict.DIVERGENT, tuple(reasons)
    if compared == 0:
        return (
            FirmwareIdentityVerdict.UNVERIFIABLE,
            ("no loadable ELF bytes could be read back from the target and compared",),
        )
    if compared == total:
        return (
            FirmwareIdentityVerdict.CONFIRMED,
            (
                f"all {len(regions)} loadable region(s) ({compared} byte(s)) were read back "
                "from the target and match the ELF artifacts",
            ),
        )
    return (
        FirmwareIdentityVerdict.PARTIAL,
        (
            f"{compared} of {total} loadable byte(s) were read back and match; "
            "the remaining bytes could not be verified",
        ),
    )
