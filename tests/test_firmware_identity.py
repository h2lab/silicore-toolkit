# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Firmware identity compares loaded ELF artifacts with target bytes and stays explicit."""

import hashlib
import struct
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from pyGdbToolkit.firmware_identity import (
    check_firmware_identity,
    firmware_identity_check_request,
)
from pyGdbToolkit.shared.firmware_identity import (
    FirmwareIdentityVerdict,
    RegionOutcome,
    compute_verdict,
)

_BASE = 0x08000000


def _string_table(names: list[str]) -> tuple[bytes, dict[str, int]]:
    blob = b"\x00"
    offsets: dict[str, int] = {}
    for name in names:
        offsets[name] = len(blob)
        blob += name.encode("ascii") + b"\x00"
    return blob, offsets


def _make_elf(
    segments: list[dict[str, Any]],
    build_id: bytes | None = None,
    symbols: tuple[tuple[str, int, int], ...] = (),
    entry: int = _BASE + 1,
) -> bytes:
    """Assemble a minimal ELF32 little-endian Arm executable for the check."""
    ehsize, phentsize, shentsize = 52, 32, 40
    offset = ehsize + len(segments) * phentsize
    phdrs, contents = b"", b""
    segment_offsets: list[int] = []
    for segment in segments:
        segment_offsets.append(offset)
        content: bytes = segment["content"]
        memsz = segment.get("memsz", len(content))
        filesz = segment.get("filesz", len(content))
        phdrs += struct.pack(
            "<8I", 1, offset, segment["vaddr"], segment["paddr"], filesz, memsz, 5, 4
        )
        contents += content
        offset += len(content)
    note = b""
    if build_id is not None:
        padding = b"\x00" * (-len(build_id) % 4)
        note = struct.pack("<3I", 4, len(build_id), 3) + b"GNU\x00" + build_id + padding
    note_offset = offset
    offset += len(note)
    strtab, string_offsets = _string_table([name for name, _, _ in symbols])
    symtab = b"\x00" * 16
    for name, value, size in symbols:
        symtab += struct.pack("<IIIBBH", string_offsets[name], value, size, 0x12, 0, 1)
    symtab_offset = offset
    offset += len(symtab)
    strtab_offset = offset
    offset += len(strtab)
    shstrtab, section_names = _string_table(
        [".text", ".note.gnu.build-id", ".symtab", ".strtab", ".shstrtab"]
    )
    shstrtab_offset = offset
    offset += len(shstrtab)
    shoff = offset

    def shdr(
        name: str,
        kind: int,
        address: int,
        file_offset: int,
        size: int,
        link: int = 0,
        info: int = 0,
        entsize: int = 0,
    ) -> bytes:
        return struct.pack(
            "<10I", section_names[name], kind, 0, address, file_offset, size, link, info, 4, entsize
        )

    shdrs = struct.pack("<10I", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    shdrs += shdr(".text", 1, segments[0]["vaddr"], segment_offsets[0], len(segments[0]["content"]))
    shdrs += shdr(".note.gnu.build-id", 7, 0, note_offset, len(note))
    shdrs += shdr(".symtab", 2, 0, symtab_offset, len(symtab), link=4, info=1, entsize=16)
    shdrs += shdr(".strtab", 3, 0, strtab_offset, len(strtab))
    shdrs += shdr(".shstrtab", 3, 0, shstrtab_offset, len(shstrtab))
    ehdr = (
        b"\x7fELF"
        + bytes([1, 1, 1, 0, 0])
        + b"\x00" * 7
        + struct.pack(
            "<HHIIIIIHHHHHH", 2, 40, 1, entry, ehsize, shoff, 0, ehsize, phentsize,
            len(segments), shentsize, 6, 5,
        )
    )
    return ehdr + phdrs + contents + note + symtab + strtab + shstrtab + shdrs


class _FakeSymbol:
    def __init__(self, address: int) -> None:
        self._address = address

    def value(self) -> Any:
        return SimpleNamespace(address=self._address)


def _install(
    monkeypatch: pytest.MonkeyPatch,
    fake_gdb: ModuleType,
    executable: Path | None,
    flash: bytes = b"",
    *,
    base: int = _BASE,
    connected: bool = True,
    max_reply: int | None = None,
    symbols: dict[str, int] | None = None,
    objfiles: list[Any] | None = None,
) -> None:
    """Install a fake progspace, remote connection and symbol resolution."""

    class _Connection:
        type = "remote"

        def send_packet(self, packet: str) -> bytes:
            address, length = (int(value, 16) for value in packet[1:].split(","))
            if max_reply is not None:
                length = min(length, max_reply)
            start = address - base
            if start < 0 or start + length > len(flash):
                return b"E01"
            return flash[start : start + length].hex().encode("ascii")

    class _Inferior:
        connection = _Connection() if connected else None
        pid = 0

    fake_gdb._inferior = _Inferior()
    filename = None if executable is None else str(executable)
    monkeypatch.setattr(
        fake_gdb,
        "current_progspace",
        lambda: SimpleNamespace(filename=filename),
        raising=False,
    )
    monkeypatch.setattr(fake_gdb, "objfiles", lambda: objfiles or [], raising=False)
    resolved = symbols or {}
    monkeypatch.setattr(
        fake_gdb,
        "lookup_global_symbol",
        lambda name: _FakeSymbol(resolved[name]) if name in resolved else None,
        raising=False,
    )


def test_matching_regions_and_symbols_confirm_identity(
    monkeypatch: pytest.MonkeyPatch, fake_gdb: ModuleType, tmp_path: Path
) -> None:
    """A full compare reports fingerprints, equal digests and a confirmed verdict."""
    content = bytes(range(256)) * 7
    build_id = bytes.fromhex("aa" * 20)
    data = _make_elf(
        [{"paddr": _BASE, "vaddr": _BASE, "content": content}],
        build_id=build_id,
        symbols=(("main", _BASE + 0x101, 64),),
    )
    executable = tmp_path / "firmware.elf"
    executable.write_bytes(data)
    # Short remote replies and the Thumb interworking bit must not break the match.
    _install(
        monkeypatch,
        fake_gdb,
        executable,
        content,
        max_reply=300,
        symbols={"main": _BASE + 0x100},
    )
    result = check_firmware_identity()
    assert result["verdict"] == "confirmed"
    assert result["compared_bytes"] == len(content)
    assert result["total_loadable_bytes"] == len(content)
    assert result["target_read"] == {"available": True, "unavailable_reason": None}
    (elf,) = result["executables"]
    assert elf["sha256"] == hashlib.sha256(data).hexdigest()
    assert elf["build_id"] == build_id.hex()
    assert elf["machine"] == "EM_ARM"
    assert elf["entry_point"] == f"0x{_BASE + 1:x}"
    (region,) = elf["regions"]
    assert region["match"] is True
    assert region["compared_bytes"] == len(content)
    assert region["elf_sha256"] == region["observed_sha256"] == (
        hashlib.sha256(content).hexdigest()
    )
    assert region["first_divergence"] is None and region["unavailable_reason"] is None
    (check,) = elf["symbol_checks"]
    assert check == {
        "name": "main",
        "elf_address": f"0x{_BASE + 0x101:x}",
        "gdb_address": f"0x{_BASE + 0x100:x}",
        "match": True,
        "unavailable_reason": None,
    }


def test_divergent_flash_reports_the_first_differing_address(
    monkeypatch: pytest.MonkeyPatch, fake_gdb: ModuleType, tmp_path: Path
) -> None:
    content = b"\x11" * 64
    executable = tmp_path / "firmware.elf"
    executable.write_bytes(_make_elf([{"paddr": _BASE, "vaddr": _BASE, "content": content}]))
    observed = bytearray(content)
    observed[7] ^= 0xFF
    _install(monkeypatch, fake_gdb, executable, bytes(observed))
    result = check_firmware_identity()
    assert result["verdict"] == "divergent"
    assert any("differ from the ELF artifact" in reason for reason in result["verdict_reasons"])
    (region,) = result["executables"][0]["regions"]
    assert region["match"] is False
    assert region["first_divergence"] == f"0x{_BASE + 7:x}"
    assert region["elf_sha256"] != region["observed_sha256"]


def test_unreadable_target_memory_is_unverifiable(
    monkeypatch: pytest.MonkeyPatch, fake_gdb: ModuleType, tmp_path: Path
) -> None:
    executable = tmp_path / "firmware.elf"
    executable.write_bytes(_make_elf([{"paddr": _BASE, "vaddr": _BASE, "content": b"\x22" * 32}]))
    _install(monkeypatch, fake_gdb, executable, b"")
    result = check_firmware_identity()
    assert result["verdict"] == "unverifiable"
    (region,) = result["executables"][0]["regions"]
    assert region["match"] is None and region["compared_bytes"] == 0
    assert "remote memory read failed" in region["unavailable_reason"]


def test_missing_remote_connection_never_uses_file_backed_memory(
    monkeypatch: pytest.MonkeyPatch, fake_gdb: ModuleType, tmp_path: Path
) -> None:
    content = b"\x33" * 16
    executable = tmp_path / "firmware.elf"
    executable.write_bytes(_make_elf([{"paddr": _BASE, "vaddr": _BASE, "content": content}]))
    _install(monkeypatch, fake_gdb, executable, content, connected=False)
    result = check_firmware_identity()
    assert result["verdict"] == "unverifiable"
    assert result["target_read"]["available"] is False
    assert "no remote target connection" in result["target_read"]["unavailable_reason"]
    (region,) = result["executables"][0]["regions"]
    assert "no remote target connection" in region["unavailable_reason"]


def test_partially_verified_firmware_is_partial(
    monkeypatch: pytest.MonkeyPatch, fake_gdb: ModuleType, tmp_path: Path
) -> None:
    """A matching readable region plus an unreadable one is partial, not confirmed."""
    readable, unreadable = b"\x44" * 32, b"\x55" * 32
    executable = tmp_path / "firmware.elf"
    executable.write_bytes(
        _make_elf(
            [
                {"paddr": _BASE, "vaddr": _BASE, "content": readable},
                {"paddr": 0x9000_0000, "vaddr": 0x9000_0000, "content": unreadable},
            ]
        )
    )
    _install(monkeypatch, fake_gdb, executable, readable)
    result = check_firmware_identity()
    assert result["verdict"] == "partial"
    assert result["compared_bytes"] == len(readable)
    first, second = result["executables"][0]["regions"]
    assert first["match"] is True
    assert second["match"] is None and second["unavailable_reason"]


def test_compare_budget_truncation_is_partial_and_explicit(
    monkeypatch: pytest.MonkeyPatch, fake_gdb: ModuleType, tmp_path: Path
) -> None:
    import pyGdbToolkit.firmware_identity as module

    content = b"\x66" * 96
    executable = tmp_path / "firmware.elf"
    executable.write_bytes(_make_elf([{"paddr": _BASE, "vaddr": _BASE, "content": content}]))
    _install(monkeypatch, fake_gdb, executable, content)
    monkeypatch.setattr(module, "MAX_FIRMWARE_COMPARE_BYTES", 64)
    result = check_firmware_identity()
    assert result["verdict"] == "partial"
    assert result["compared_bytes"] == 64
    (region,) = result["executables"][0]["regions"]
    assert region["match"] is True and region["compared_bytes"] == 64
    assert "budget exhausted" in region["unavailable_reason"]


def test_symbol_address_disagreement_is_divergent(
    monkeypatch: pytest.MonkeyPatch, fake_gdb: ModuleType, tmp_path: Path
) -> None:
    """Matching flash with stale loaded symbols cannot be reported as confirmed."""
    content = b"\x77" * 32
    executable = tmp_path / "firmware.elf"
    executable.write_bytes(
        _make_elf(
            [{"paddr": _BASE, "vaddr": _BASE, "content": content}],
            symbols=(("app_entry", _BASE + 0x10, 16),),
        )
    )
    _install(monkeypatch, fake_gdb, executable, content, symbols={"app_entry": _BASE + 0x20})
    result = check_firmware_identity()
    assert result["verdict"] == "divergent"
    assert any("symbol address" in reason for reason in result["verdict_reasons"])
    (check,) = result["executables"][0]["symbol_checks"]
    assert check["match"] is False


def test_no_loaded_elf_is_unverifiable(
    monkeypatch: pytest.MonkeyPatch, fake_gdb: ModuleType
) -> None:
    _install(monkeypatch, fake_gdb, None)
    result = check_firmware_identity()
    assert result["verdict"] == "unverifiable"
    assert result["verdict_reasons"] == ["no ELF executable is loaded in GDB"]
    assert result["executables"] == []


def test_unreadable_or_malformed_artifacts_are_reported_not_hidden(
    monkeypatch: pytest.MonkeyPatch, fake_gdb: ModuleType, tmp_path: Path
) -> None:
    missing = tmp_path / "missing.elf"
    malformed = tmp_path / "broken.elf"
    malformed.write_bytes(b"not an elf")
    _install(
        monkeypatch,
        fake_gdb,
        missing,
        objfiles=[SimpleNamespace(filename=str(malformed), owner=None)],
    )
    result = check_firmware_identity()
    assert result["verdict"] == "unverifiable"
    first, second = result["executables"]
    assert "cannot read the ELF file" in first["unavailable_reason"]
    assert "not a readable ELF file" in second["unavailable_reason"]


def test_objfiles_are_deduplicated_and_shared_symbols_skipped(
    monkeypatch: pytest.MonkeyPatch, fake_gdb: ModuleType, tmp_path: Path
) -> None:
    """Separate-debug objfiles are skipped; ambiguous symbol names are never checked."""
    kernel_content, app_content = b"\x88" * 32, b"\x99" * 32
    kernel = tmp_path / "kernel.elf"
    kernel.write_bytes(
        _make_elf(
            [{"paddr": _BASE, "vaddr": _BASE, "content": kernel_content}],
            symbols=(("main", _BASE + 4, 8), ("kernel_only", _BASE + 8, 8)),
        )
    )
    app = tmp_path / "app.elf"
    app.write_bytes(
        _make_elf(
            [{"paddr": _BASE + 0x100, "vaddr": _BASE + 0x100, "content": app_content}],
            symbols=(("main", _BASE + 0x104, 8),),
        )
    )
    flash = kernel_content + b"\x00" * (0x100 - len(kernel_content)) + app_content
    _install(
        monkeypatch,
        fake_gdb,
        kernel,
        flash,
        symbols={"kernel_only": _BASE + 8, "main": _BASE + 4},
        objfiles=[
            SimpleNamespace(filename=str(kernel), owner=None),
            SimpleNamespace(filename=str(app), owner=None),
            SimpleNamespace(filename=str(app) + ".debug", owner=object()),
        ],
    )
    result = check_firmware_identity()
    assert [elf["path"] for elf in result["executables"]] == [str(kernel), str(app)]
    assert result["verdict"] == "confirmed"
    kernel_checks = result["executables"][0]["symbol_checks"]
    assert [check["name"] for check in kernel_checks] == ["kernel_only"]
    assert result["executables"][1]["symbol_checks"] == []


def test_an_unanalyzed_elf_downgrades_a_confirmed_verdict(
    monkeypatch: pytest.MonkeyPatch, fake_gdb: ModuleType, tmp_path: Path
) -> None:
    """A fully matching ELF next to an unreadable one cannot confirm overall identity."""
    content = b"\xaa" * 32
    executable = tmp_path / "firmware.elf"
    executable.write_bytes(_make_elf([{"paddr": _BASE, "vaddr": _BASE, "content": content}]))
    broken = tmp_path / "broken.elf"
    broken.write_bytes(b"not an elf")
    _install(
        monkeypatch,
        fake_gdb,
        executable,
        content,
        objfiles=[SimpleNamespace(filename=str(broken), owner=None)],
    )
    result = check_firmware_identity()
    assert result["verdict"] == "partial"
    assert any("could not be analyzed" in reason for reason in result["verdict_reasons"])
    assert result["executables"][0]["regions"][0]["match"] is True


def test_request_wrapper_reports_unexpected_failures(
    monkeypatch: pytest.MonkeyPatch, fake_gdb: ModuleType
) -> None:
    import pyGdbToolkit.firmware_identity as module

    def boom() -> None:
        raise ValueError("boom")

    monkeypatch.setattr(module, "_loaded_elf_paths", boom)
    assert firmware_identity_check_request() == {
        "error": "firmware identity check failed: boom"
    }


@pytest.mark.parametrize(
    "regions,mismatches,checked,expected",
    [
        ((), 0, 0, FirmwareIdentityVerdict.UNVERIFIABLE),
        ((RegionOutcome(8, 0, False),), 0, 0, FirmwareIdentityVerdict.UNVERIFIABLE),
        ((RegionOutcome(8, 8, False),), 0, 0, FirmwareIdentityVerdict.CONFIRMED),
        ((RegionOutcome(8, 8, False), RegionOutcome(8, 4, False)), 0, 2,
         FirmwareIdentityVerdict.PARTIAL),
        ((RegionOutcome(8, 4, True),), 0, 0, FirmwareIdentityVerdict.DIVERGENT),
        ((RegionOutcome(8, 8, False),), 1, 1, FirmwareIdentityVerdict.DIVERGENT),
    ],
)
def test_verdicts_are_explicit_and_never_extrapolate(
    regions: tuple[RegionOutcome, ...],
    mismatches: int,
    checked: int,
    expected: FirmwareIdentityVerdict,
) -> None:
    verdict, reasons = compute_verdict(regions, mismatches, checked)
    assert verdict is expected
    assert reasons


def test_inconsistent_outcome_counters_are_rejected() -> None:
    with pytest.raises(ValueError):
        RegionOutcome(4, 8, False)
    with pytest.raises(ValueError):
        compute_verdict((), 2, 1)
