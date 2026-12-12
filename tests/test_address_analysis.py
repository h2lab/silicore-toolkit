# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Address analysis correlates GDB views independently and reports every missing part."""

import sys
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from pyGdbToolkit.address_analysis import analyze_address, analyze_address_request


class _Symtab:
    """Symbol table stub exposing filename and fullname like GDB."""

    def __init__(self, filename: str, fullname: str | None) -> None:
        self.filename = filename
        self._fullname = fullname

    def fullname(self) -> str | None:
        return self._fullname


def _install(
    monkeypatch: pytest.MonkeyPatch,
    fake_gdb: ModuleType,
    *,
    symbol_text: str = "No symbol matches the address.",
    block: Any = None,
    sal: Any = None,
    instructions: Any = None,
    memory: bytes | None = None,
    progspace: Any = None,
    connected: bool = True,
    file_memory: bytes | None = None,
) -> list[tuple[int, int]]:
    """Install controllable GDB behavior and return the recorded memory reads."""
    reads: list[tuple[int, int]] = []
    commands: list[str] = []

    def execute(command: str, to_string: bool = False) -> str:
        assert to_string is True
        commands.append(command)
        return symbol_text + "\n"

    disassembler = ModuleType("gdb.disassembler")
    registered: dict[str, Any] = {}

    class _Disassembler:
        def __init__(self, name: str) -> None:
            self.name = name

    def register_disassembler(decoder: Any, architecture: str) -> Any:
        previous = registered.pop(architecture, None)
        if decoder is not None:
            registered[architecture] = decoder
        return previous

    def builtin_disassemble(info: Any, source: Any) -> Any:
        source.read_memory(2)
        return instructions

    disassembler.Disassembler = _Disassembler
    disassembler.register_disassembler = register_disassembler
    disassembler.builtin_disassemble = builtin_disassemble
    monkeypatch.setitem(sys.modules, "gdb.disassembler", disassembler)

    class _Architecture:
        def name(self) -> str:
            return "test"

        def disassemble(self, start_pc: int, count: int) -> Any:
            if isinstance(instructions, Exception):
                raise instructions
            if instructions is None:
                raise fake_gdb.error("Cannot access memory at the address")
            if instructions:
                registered["test"](SimpleNamespace(address=start_pc))
            return instructions

    class _Connection:
        type = "remote"

        def send_packet(self, packet: str) -> bytes:
            match = packet[1:].split(",")
            address, length = (int(value, 16) for value in match)
            reads.append((address, length))
            if memory is None:
                return b"E01"
            return memory[:length].hex().encode("ascii")

    class _Inferior:
        connection = _Connection() if connected else None
        pid = 0

        def architecture(self) -> _Architecture:
            return _Architecture()

        def read_memory(self, address: int, length: int) -> memoryview:
            if connected:
                raise AssertionError("connected analysis must not read file-backed memory")
            if file_memory is None:
                raise fake_gdb.MemoryError("no file-backed memory")
            return memoryview(file_memory[:length])

    monkeypatch.setattr(fake_gdb, "execute", execute, raising=False)
    monkeypatch.setattr(fake_gdb, "block_for_pc", lambda pc: block, raising=False)
    monkeypatch.setattr(
        fake_gdb,
        "find_pc_line",
        lambda pc: sal if sal is not None else SimpleNamespace(symtab=None, line=0),
        raising=False,
    )
    monkeypatch.setattr(fake_gdb, "current_progspace", lambda: progspace, raising=False)
    monkeypatch.setattr(fake_gdb, "_commands", commands, raising=False)
    fake_gdb._inferior = _Inferior()
    return reads


def test_analysis_correlates_symbol_source_instruction_and_target_bytes(
    fake_gdb: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    address = 0x08000134
    function_block = SimpleNamespace(
        function=SimpleNamespace(print_name="main"),
        start=0x08000130,
        end=0x08000150,
        superblock=None,
    )
    inner_block = SimpleNamespace(function=None, superblock=function_block)
    progspace = SimpleNamespace(
        filename="/tmp/firmware.elf",
        objfile_for_address=lambda pc: SimpleNamespace(filename="/tmp/firmware.elf"),
    )
    reads = _install(
        monkeypatch,
        fake_gdb,
        symbol_text="main + 4 in section .text of /tmp/firmware.elf",
        block=inner_block,
        sal=SimpleNamespace(symtab=_Symtab("main.c", "/src/main.c"), line=42),
        instructions=[{"addr": address, "asm": " push {r7, lr} ", "length": 2}],
        memory=b"\x80\xb5" + b"\x00" * 14,
        progspace=progspace,
    )

    result = analyze_address(address)

    assert fake_gdb._commands == ["info symbol 0x8000134"]
    assert result["address"] == "0x8000134"
    assert result["symbol"] == {
        "available": True,
        "unavailable_reason": None,
        "name": "main",
        "offset": 4,
        "section": ".text",
        "objfile": "/tmp/firmware.elf",
    }
    assert result["function"] == {
        "available": True,
        "unavailable_reason": None,
        "name": "main",
        "start": "0x8000130",
        "end": "0x8000150",
    }
    assert result["source"] == {
        "available": True,
        "unavailable_reason": None,
        "file": "/src/main.c",
        "line": 42,
    }
    assert result["instruction"] == {
        "available": True,
        "unavailable_reason": None,
        "address": "0x8000134",
        "assembly": "push {r7, lr}",
        "length": 2,
        "bytes": "80b5",
        "source": "remote-target",
    }
    assert result["elf"] == {
        "executable": "/tmp/firmware.elf",
        "objfile": "/tmp/firmware.elf",
        "section": ".text",
        "unavailable_reason": None,
    }
    assert result["observed_bytes"] == {
        "available": True,
        "unavailable_reason": None,
        "bytes": "80b5" + "00" * 14,
        "length": 16,
        "byte_order": "address-ascending",
        "source": "remote-target",
    }
    assert reads == [(address, 16)]


def test_each_missing_correlation_is_reported_with_its_reason(
    fake_gdb: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    reads = _install(monkeypatch, fake_gdb, symbol_text="No symbol matches 0x20000000.")

    result = analyze_address(0x20000000)

    assert result["symbol"] == {
        "available": False,
        "unavailable_reason": "No symbol matches 0x20000000.",
    }
    assert result["function"]["available"] is False
    assert "no debug-information function" in result["function"]["unavailable_reason"]
    assert result["source"]["available"] is False
    assert "no source line information" in result["source"]["unavailable_reason"]
    assert result["instruction"]["available"] is False
    assert result["instruction"]["unavailable_reason"] == "instruction bytes were not observed"
    assert result["elf"] == {
        "executable": None,
        "objfile": None,
        "section": None,
        "unavailable_reason": "no loaded ELF section could be associated with the address",
    }
    observed = result["observed_bytes"]
    assert observed["available"] is False and observed["bytes"] is None
    assert "E01" in observed["unavailable_reason"]
    assert reads == [(0x20000000, 16)]


def test_partial_debug_information_still_reports_observed_bytes(
    fake_gdb: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    progspace = SimpleNamespace(filename=None, objfile_for_address=lambda pc: None)
    reads = _install(
        monkeypatch,
        fake_gdb,
        symbol_text="Reset_Handler in section .text",
        instructions=[],
        memory=bytes(range(16)),
        progspace=progspace,
    )

    result = analyze_address(0x08000000)

    assert result["symbol"]["name"] == "Reset_Handler"
    assert result["symbol"]["offset"] == 0
    assert result["symbol"]["objfile"] is None
    assert result["instruction"] == {
        "available": False,
        "unavailable_reason": "GDB returned no instruction at the address",
    }
    assert result["elf"] == {
        "executable": None,
        "objfile": None,
        "section": ".text",
        "unavailable_reason": None,
    }
    assert result["observed_bytes"]["bytes"] == bytes(range(16)).hex()
    assert reads == [(0x08000000, 16)]


def test_disconnected_or_incomplete_memory_is_not_reported_as_observed(
    fake_gdb: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    reads = _install(monkeypatch, fake_gdb, memory=bytes(range(16)), connected=False)
    result = analyze_address(0x8000000)
    assert reads == []
    assert result["observed_bytes"]["unavailable_reason"] == "no remote target connection"
    assert result["instruction"]["available"] is False

    reads = _install(monkeypatch, fake_gdb, memory=b"\x00\x01")
    result = analyze_address(0x8000000)
    assert reads == [(0x8000000, 16)]
    assert "incomplete" in result["observed_bytes"]["unavailable_reason"]
    assert result["instruction"]["available"] is False


def test_disconnected_disassembly_uses_file_bytes_without_claiming_target_observation(
    fake_gdb: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    reads = _install(
        monkeypatch,
        fake_gdb,
        connected=False,
        file_memory=b"\x80\xb5" + b"\x00" * 14,
        instructions=[{"addr": 0x8000000, "asm": "push {r7, lr}", "length": 2}],
    )
    result = analyze_address(0x8000000)
    assert reads == []
    assert result["observed_bytes"]["available"] is False
    assert result["instruction"]["bytes"] == "80b5"
    assert result["instruction"]["source"] == "gdb-file-memory"


def test_disassembly_cannot_read_beyond_the_approved_capture(
    fake_gdb: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    reads = _install(
        monkeypatch,
        fake_gdb,
        instructions=[{"addr": 0x8000000, "asm": "test", "length": 2}],
        memory=bytes(range(16)),
    )
    disassembler = sys.modules["gdb.disassembler"]
    monkeypatch.setattr(
        disassembler,
        "builtin_disassemble",
        lambda info, source: source.read_memory(2, 15),
    )

    result = analyze_address(0x8000000)

    assert reads == [(0x8000000, 16)]
    assert result["observed_bytes"]["available"] is True
    assert result["instruction"]["available"] is False
    assert "exceeds the captured memory range" in result["instruction"]["unavailable_reason"]


def test_observed_window_is_clamped_to_the_address_domain(
    fake_gdb: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    reads = _install(monkeypatch, fake_gdb, memory=b"\xff")

    result = analyze_address(2**64 - 1)

    assert result["observed_bytes"]["bytes"] == "ff"
    assert reads == [(2**64 - 1, 1)]


@pytest.mark.parametrize("address", [-1, 2**64, True, "0x10", 1.0, None])
def test_invalid_addresses_are_rejected_before_any_gdb_access(address: Any) -> None:
    """Validation fails first; the fake GDB module has no lookup functions installed."""
    with pytest.raises(ValueError, match="64-bit address domain"):
        analyze_address(address)
    assert analyze_address_request(address) == {
        "error": "address must be an integer within the 64-bit address domain"
    }
