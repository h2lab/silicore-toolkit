# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Firmware identity verification: compare loaded ELF artifacts with the target.

The check reads the loadable (file-backed ``PT_LOAD``) regions of every ELF
executable loaded in GDB back from the target at their load addresses, through
the remote connection only, and compares them byte by byte with the artifact
contents. It reports each artifact's SHA-256 fingerprint and GNU build id, the
per-region digests of the compared bytes, bounded symbol address spot checks,
and an explicit verdict: ``confirmed``, ``partial``, ``divergent`` or
``unverifiable``. Local ELF integrity is never treated as target identity.
"""

import hashlib
import io
import re
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import gdb
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import NoteSection, SymbolTableSection

from .shared.firmware_identity import (
    FIRMWARE_COMPARE_CHUNK_BYTES,
    MAX_FIRMWARE_COMPARE_BYTES,
    MAX_FIRMWARE_ELF_BYTES,
    MAX_FIRMWARE_ELF_FILES,
    MAX_FIRMWARE_REGIONS_PER_ELF,
    MAX_FIRMWARE_SYMBOL_CHECKS,
    FirmwareIdentityVerdict,
    RegionOutcome,
    compute_verdict,
)

_NOTE = (
    "A confirmed verdict covers only the regions read back from the target and compared "
    "during this check. The SHA-256 of a local or transferred ELF proves file integrity, "
    "not the identity of the executing firmware; RAM contents, regions that were not read "
    "and later reprogramming are not covered. Correlate each reported ELF sha256 with the "
    "transferred artifact digests before trusting symbol-based reasoning."
)


class _RemoteReadError(RuntimeError):
    """A direct remote-target memory read failed or returned malformed data."""


def _remote_reader() -> tuple[Callable[[int, int], bytes] | None, str | None]:
    """Build a reader bound to the remote connection, bypassing file-backed memory."""
    try:
        connection = gdb.selected_inferior().connection
    except (gdb.error, RuntimeError) as error:
        return None, f"no selected inferior: {error}"
    if connection is None or connection.type not in ("remote", "extended-remote"):
        return None, "no remote target connection; observed bytes would come from GDB's files"
    send_packet = getattr(connection, "send_packet", None)
    if send_packet is None:
        return None, "GDB cannot read directly from the remote connection"

    def read(address: int, length: int) -> bytes:
        try:
            reply = send_packet(f"m{address:x},{length:x}")
        except (gdb.error, RuntimeError) as error:
            raise _RemoteReadError(f"target memory read failed: {error}") from error
        if (
            not isinstance(reply, bytes)
            or re.fullmatch(rb"E[0-9a-fA-F]{2}", reply) is not None
            or re.fullmatch(rb"(?:[0-9a-fA-F]{2})+", reply) is None
        ):
            raise _RemoteReadError(f"remote memory read failed: {reply!r}")
        data = bytes.fromhex(reply.decode("ascii"))
        if len(data) > length:
            raise _RemoteReadError("remote memory read returned more data than requested")
        return data

    return read, None


def _loaded_elf_paths() -> tuple[list[str], bool]:
    """Collect the executable and objfile paths loaded in GDB, in a stable order."""
    paths: list[str] = []
    try:
        progspace = gdb.current_progspace()
    except (gdb.error, RuntimeError):
        progspace = None
    if progspace is not None and progspace.filename:
        paths.append(progspace.filename)
    try:
        objfiles = list(gdb.objfiles())
    except (gdb.error, RuntimeError):
        objfiles = []
    for objfile in objfiles:
        if getattr(objfile, "owner", None) is not None:
            continue
        filename = getattr(objfile, "filename", None)
        if filename and filename not in paths:
            paths.append(filename)
    return paths[:MAX_FIRMWARE_ELF_FILES], len(paths) > MAX_FIRMWARE_ELF_FILES


def _build_id(elf: ELFFile) -> str | None:
    """Extract the GNU build id note, when the artifact carries one."""
    for section in elf.iter_sections():
        if not isinstance(section, NoteSection):
            continue
        for note in section.iter_notes():
            if note["n_type"] != "NT_GNU_BUILD_ID":
                continue
            descriptor = note["n_desc"]
            if isinstance(descriptor, bytes):
                return descriptor.hex()
            if isinstance(descriptor, str):
                return descriptor
    return None


def _parse_artifact(path: str) -> dict[str, Any]:
    """Read and parse one ELF artifact without any target access."""
    try:
        with Path(path).open("rb") as stream:
            data = stream.read(MAX_FIRMWARE_ELF_BYTES + 1)
    except OSError as error:
        return {"path": path, "unavailable_reason": f"cannot read the ELF file: {error}"}
    if len(data) > MAX_FIRMWARE_ELF_BYTES:
        return {
            "path": path,
            "unavailable_reason": f"ELF file exceeds {MAX_FIRMWARE_ELF_BYTES} bytes",
        }
    try:
        elf = ELFFile(io.BytesIO(data))
        regions: list[dict[str, Any]] = []
        for segment in elf.iter_segments():
            header = segment.header
            if header["p_type"] != "PT_LOAD" or int(header["p_filesz"]) <= 0:
                continue
            offset, size = int(header["p_offset"]), int(header["p_filesz"])
            regions.append(
                {
                    "load_address": int(header["p_paddr"]),
                    "virtual_address": int(header["p_vaddr"]),
                    "file_size": size,
                    "memory_size": int(header["p_memsz"]),
                    "content": data[offset : offset + size],
                    "content_complete": offset + size <= len(data),
                }
            )
        regions.sort(key=lambda region: (region["load_address"], region["virtual_address"]))
        candidates: list[tuple[str, int, int]] = []
        for section in elf.iter_sections():
            if not isinstance(section, SymbolTableSection) or section.name != ".symtab":
                continue
            for symbol in section.iter_symbols():
                info = symbol["st_info"]
                if (
                    not symbol.name
                    or info["type"] != "STT_FUNC"
                    or info["bind"] != "STB_GLOBAL"
                    or symbol["st_shndx"] == "SHN_UNDEF"
                ):
                    continue
                candidates.append(
                    (str(symbol.name), int(symbol["st_value"]), int(symbol["st_size"]))
                )
        machine = str(elf["e_machine"])
        entry = int(elf["e_entry"])
    except (ELFError, KeyError, TypeError, ValueError, OverflowError) as error:
        return {"path": path, "unavailable_reason": f"not a readable ELF file: {error}"}
    return {
        "path": path,
        "unavailable_reason": None,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "build_id": _build_id(elf),
        "machine": machine,
        "entry_point": f"0x{entry:x}",
        "parsed_regions": regions,
        "symbol_candidates": candidates,
    }


def _compare_region(
    read: Callable[[int, int], bytes], region: dict[str, Any], budget: int
) -> tuple[dict[str, Any], RegionOutcome, int]:
    """Compare one loadable region with target memory within the byte budget."""
    content: bytes = region["content"]
    load_address: int = region["load_address"]
    size = len(content)
    elf_digest, observed_digest = hashlib.sha256(), hashlib.sha256()
    compared = 0
    first_divergence: int | None = None
    reason: str | None = None
    if not region["content_complete"]:
        reason = "ELF program header exceeds the file size"
    elif load_address + size > 2**64:
        reason = "load region exceeds the 64-bit address domain"
    else:
        limit = min(size, budget)
        while compared < limit:
            request = min(FIRMWARE_COMPARE_CHUNK_BYTES, limit - compared)
            try:
                observed = read(load_address + compared, request)
            except _RemoteReadError as error:
                reason = str(error)
                break
            if not observed:
                reason = "remote memory read returned no data"
                break
            expected = content[compared : compared + len(observed)]
            observed_digest.update(observed)
            elf_digest.update(expected)
            if observed != expected:
                delta = next(
                    index
                    for index, (left, right) in enumerate(zip(observed, expected))
                    if left != right
                )
                first_divergence = load_address + compared + delta
                compared += len(observed)
                break
            compared += len(observed)
        if reason is None and first_divergence is None and compared < size:
            reason = "comparison byte budget exhausted before the end of the region"
    result = {
        "load_address": f"0x{load_address:x}",
        "virtual_address": f"0x{region['virtual_address']:x}",
        "file_size": size,
        "memory_size": region["memory_size"],
        "compared_bytes": compared,
        "elf_sha256": elf_digest.hexdigest() if compared else None,
        "observed_sha256": observed_digest.hexdigest() if compared else None,
        "match": None if compared == 0 else first_divergence is None,
        "first_divergence": None if first_divergence is None else f"0x{first_divergence:x}",
        "unavailable_reason": reason,
    }
    outcome = RegionOutcome(size, compared, first_divergence is not None)
    return result, outcome, compared


def _gdb_symbol_address(name: str) -> tuple[int | None, str | None]:
    """Resolve one symbol address through GDB's loaded symbol tables."""
    for lookup_name in ("lookup_global_symbol", "lookup_static_symbol"):
        lookup = getattr(gdb, lookup_name, None)
        if lookup is None:
            continue
        try:
            symbol = lookup(name)
        except (gdb.error, RuntimeError) as error:
            return None, f"symbol lookup failed: {error}"
        if symbol is None:
            continue
        try:
            return int(symbol.value().address), None
        except (gdb.error, RuntimeError, TypeError, ValueError) as error:
            return None, f"symbol address unavailable: {error}"
    return None, "GDB did not resolve the symbol"


def _check_symbols(
    candidates: list[tuple[str, int, int]], shared_names: set[str]
) -> tuple[list[dict[str, Any]], int, int]:
    """Spot-check GDB's resolved addresses for a bounded unique-name symbol sample."""
    unique = [entry for entry in candidates if entry[0] not in shared_names]
    unique.sort(key=lambda entry: (-entry[2], entry[0]))
    checks: list[dict[str, Any]] = []
    checked = mismatches = 0
    for name, elf_address, _ in unique[:MAX_FIRMWARE_SYMBOL_CHECKS]:
        gdb_address, reason = _gdb_symbol_address(name)
        match: bool | None = None
        if gdb_address is not None:
            # Bit 0 is tolerated as an interworking (for example Thumb) address bit.
            match = (gdb_address & ~1) == (elf_address & ~1)
            checked += 1
            mismatches += int(match is False)
        checks.append(
            {
                "name": name,
                "elf_address": f"0x{elf_address:x}",
                "gdb_address": None if gdb_address is None else f"0x{gdb_address:x}",
                "match": match,
                "unavailable_reason": reason,
            }
        )
    return checks, checked, mismatches


def check_firmware_identity() -> dict[str, Any]:
    """Compare every loaded ELF executable with the firmware observed on the target.

    For each ELF loaded in GDB, the check reports the file's SHA-256
    fingerprint and GNU build id, then reads each file-backed ``PT_LOAD``
    region back from the target at its load (flash) address through the remote
    connection and compares it byte by byte with the artifact. A bounded
    sample of globally unique function symbols is also checked against GDB's
    resolved addresses. Every part that cannot be verified carries an explicit
    ``unavailable_reason``.

    Returns
    -------
    dict[str, Any]
        The explicit ``verdict`` (``confirmed``, ``partial``, ``divergent``
        or ``unverifiable``) with its reasons, per-executable fingerprints,
        per-region comparison digests and symbol spot checks. At most
        ``MAX_FIRMWARE_COMPARE_BYTES`` target bytes are read in total.
    """
    paths, files_truncated = _loaded_elf_paths()
    read, target_reason = _remote_reader()
    artifacts = [_parse_artifact(path) for path in paths]
    name_counts: Counter[str] = Counter()
    for artifact in artifacts:
        name_counts.update({name for name, _, _ in artifact.get("symbol_candidates", [])})
    shared_names = {name for name, count in name_counts.items() if count > 1}
    budget = MAX_FIRMWARE_COMPARE_BYTES
    outcomes: list[RegionOutcome] = []
    executables: list[dict[str, Any]] = []
    symbols_checked = symbol_mismatches = 0
    for artifact in artifacts:
        if artifact["unavailable_reason"] is not None:
            executables.append(artifact)
            continue
        parsed_regions: list[dict[str, Any]] = artifact.pop("parsed_regions")
        candidates: list[tuple[str, int, int]] = artifact.pop("symbol_candidates")
        regions: list[dict[str, Any]] = []
        for region in parsed_regions[:MAX_FIRMWARE_REGIONS_PER_ELF]:
            if read is None:
                regions.append(
                    {
                        "load_address": f"0x{region['load_address']:x}",
                        "virtual_address": f"0x{region['virtual_address']:x}",
                        "file_size": region["file_size"],
                        "memory_size": region["memory_size"],
                        "compared_bytes": 0,
                        "elf_sha256": None,
                        "observed_sha256": None,
                        "match": None,
                        "first_divergence": None,
                        "unavailable_reason": target_reason,
                    }
                )
                outcomes.append(RegionOutcome(region["file_size"], 0, False))
                continue
            result, outcome, consumed = _compare_region(read, region, budget)
            budget -= consumed
            regions.append(result)
            outcomes.append(outcome)
        for region in parsed_regions[MAX_FIRMWARE_REGIONS_PER_ELF:]:
            outcomes.append(RegionOutcome(region["file_size"], 0, False))
        checks, checked, mismatches = _check_symbols(candidates, shared_names)
        symbols_checked += checked
        symbol_mismatches += mismatches
        executables.append(
            {
                **artifact,
                "regions": regions,
                "regions_truncated": len(parsed_regions) > MAX_FIRMWARE_REGIONS_PER_ELF,
                "symbol_checks": checks,
            }
        )
    verdict, reasons = compute_verdict(tuple(outcomes), symbol_mismatches, symbols_checked)
    unanalyzed = sum(
        1 for executable in executables if executable["unavailable_reason"] is not None
    )
    if (unanalyzed or files_truncated) and verdict is FirmwareIdentityVerdict.CONFIRMED:
        # An unanalyzed loaded ELF leaves loadable content unverified.
        verdict = FirmwareIdentityVerdict.PARTIAL
        reasons = (
            *reasons,
            "some loaded ELF files could not be analyzed, so their content remains unverified",
        )
    if not paths:
        reasons = ("no ELF executable is loaded in GDB",)
    elif target_reason is not None:
        reasons = (*reasons, target_reason)
    return {
        "verdict": verdict.value,
        "verdict_reasons": list(reasons),
        "executables": executables,
        "executables_truncated": files_truncated,
        "compared_bytes": sum(outcome.compared_bytes for outcome in outcomes),
        "total_loadable_bytes": sum(outcome.total_bytes for outcome in outcomes),
        "compare_budget_bytes": MAX_FIRMWARE_COMPARE_BYTES,
        "target_read": {"available": read is not None, "unavailable_reason": target_reason},
        "note": _NOTE,
    }


def firmware_identity_check_request() -> dict[str, Any]:
    """Return the firmware identity verification or an explicit error."""
    try:
        return check_firmware_identity()
    except (ELFError, OSError, ValueError, RuntimeError) as error:
        return {"error": f"firmware identity check failed: {error}"}
