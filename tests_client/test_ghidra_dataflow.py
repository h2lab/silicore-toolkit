# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded indirect-address reconstruction without a running JVM."""

from types import SimpleNamespace
from typing import Any

import pytest

import silicore_dashboard.analysis.ghidra_dataflow as dataflow
from silicore_dashboard.analysis.ghidra_dataflow import GhidraDataflow, SnapshotReader


class _Address:
    def __init__(self, value: int, memory: bool = True) -> None:
        self.value = value
        self.memory = memory

    def getOffset(self) -> int:
        return self.value

    def isMemoryAddress(self) -> bool:
        return self.memory

    def getAddressSpace(self) -> SimpleNamespace:
        return _SPACE


_SPACE = SimpleNamespace(getAddress=lambda value: _Address(int(value, 16)))


class _Parameter:
    def __init__(self, slot: int) -> None:
        self.slot = slot

    def getSlot(self) -> int:
        return self.slot


class _Node:
    def __init__(
        self,
        value: int = 0,
        *,
        constant: bool = False,
        memory: bool = False,
        parameter: int | None = None,
        size: int = 4,
        operation: Any = None,
    ) -> None:
        self.value = value
        self.constant = constant
        self.memory = memory
        self.parameter = parameter
        self.size = size
        self.operation = operation

    def getSize(self) -> int:
        return self.size

    def isConstant(self) -> bool:
        return self.constant

    def getOffset(self) -> int:
        return self.value

    def getHigh(self) -> _Parameter | None:
        return _Parameter(self.parameter) if self.parameter is not None else None

    def isInput(self) -> bool:
        return self.parameter is not None

    def getAddress(self) -> _Address:
        return _Address(self.value, self.memory)

    def getDef(self) -> Any:
        return self.operation


class _Operation:
    def __init__(self, opcode: int, address: int, *inputs: _Node) -> None:
        self.opcode = opcode
        self.address = address
        self.inputs = inputs

    def getOpcode(self) -> int:
        return self.opcode

    def getSeqnum(self) -> SimpleNamespace:
        return SimpleNamespace(getTarget=lambda: _Address(self.address))

    def getInput(self, index: int) -> _Node:
        return self.inputs[index]

    def getNumInputs(self) -> int:
        return len(self.inputs)


class _Iterator:
    def __init__(self, items: list[Any]) -> None:
        self.items = iter(items)
        self.next_item: Any = None
        self._advance()

    def _advance(self) -> None:
        self.next_item = next(self.items, None)

    def hasNext(self) -> bool:
        return self.next_item is not None

    def next(self) -> Any:
        item = self.next_item
        self._advance()
        return item


class _Function:
    def __init__(self, start: int, operations: list[_Operation], body: set[int]) -> None:
        self.start = start
        self.operations = operations
        self.body = body

    def getEntryPoint(self) -> _Address:
        return _Address(self.start)

    def getBody(self) -> SimpleNamespace:
        return SimpleNamespace(contains=lambda address: address.value in self.body)

    def getName(self) -> str:
        return f"function_{self.start:x}"


_CODE = SimpleNamespace(
    CALL=1,
    LOAD=2,
    STORE=3,
    COPY=4,
    CAST=5,
    INT_ZEXT=6,
    INT_ADD=7,
    PTRSUB=8,
    INT_MULT=9,
    INT_AND=10,
    PTRADD=11,
    SUBPIECE=12,
    MULTIEQUAL=13,
    RETURN=14,
)
_PCODE = SimpleNamespace(PcodeOp=_CODE, HighParam=_Parameter)


def _scanner(functions: list[_Function], data: bytes = b"") -> GhidraDataflow:
    factory = SimpleNamespace(
        getDefaultAddressSpace=lambda: _SPACE, getAddressSpace=lambda _: _SPACE
    )
    manager = SimpleNamespace(
        getFunctionAt=lambda address: next(
            (f for f in functions if f.start == address.value), None
        ),
        getFunctions=lambda _: _Iterator(functions),
        getFunctionCount=lambda: len(functions),
    )
    program = SimpleNamespace(getAddressFactory=lambda: factory, getFunctionManager=lambda: manager)

    def decompile(function: _Function, timeout: int, monitor: object) -> SimpleNamespace:
        high = SimpleNamespace(getPcodeOps=lambda: _Iterator(function.operations))
        return SimpleNamespace(
            decompileCompleted=lambda: True,
            getHighFunction=lambda: high,
            getErrorMessage=lambda: "",
        )

    decompiler = SimpleNamespace(decompileFunction=decompile)
    segments = (
        [(0x8000, len(data), lambda offset, size: data[offset : offset + size])] if data else []
    )
    return GhidraDataflow(
        program, decompiler, _PCODE, lambda _: None, SnapshotReader(segments, "little")
    )


def test_snapshot_reader_does_not_fill_gaps_or_cross_segment_boundaries() -> None:
    reader = SnapshotReader(
        [(0x10, 2, lambda offset, size: b"\x01\x02"[offset : offset + size])], "little"
    )
    assert reader.read(0x10, 2).value == 0x0201
    assert reader.read(0x0F, 2) is None
    assert reader.read(0x11, 2) is None
    assert reader.read(0x10, 9) is None
    with pytest.raises(OSError, match="ended"):
        SnapshotReader([(0x10, 2, lambda *_: b"")], "little").read(0x10, 2)


def test_resolves_parameterized_access_with_snapshot_and_call_provenance() -> None:
    space = _Node(0, constant=True)
    getter_return = _Operation(_CODE.RETURN, 0x2000, space, _Node(0x8000, memory=True))
    getter = _Function(0x2000, [getter_return], {0x2000})
    getter_call = _Operation(_CODE.CALL, 0x1000, _Node(0x2000, memory=True))
    caller_call = _Operation(
        _CODE.CALL, 0x1004, _Node(0x3000, memory=True), _Node(operation=getter_call)
    )
    caller = _Function(0x1000, [getter_call, caller_call], {0x1000, 0x1004})
    pointer = _Operation(_CODE.LOAD, 0x3000, space, _Node(parameter=0))
    read = _Operation(_CODE.LOAD, 0x3004, space, _Node(operation=pointer))
    stray = _Operation(_CODE.STORE, 0x9999, space, _Node(operation=pointer), space)
    callee = _Function(0x3000, [pointer, read, stray], {0x3000, 0x3004})
    data = (0x8010).to_bytes(4, "little") + bytes(12) + (0x40000000).to_bytes(4, "little")

    result = _scanner([caller, getter, callee], data).scan()

    assert result["functions_scanned"] == 3
    assert result["truncation_reason"] is None
    assert result["references"] == [
        {
            "function_address": 0x3000,
            "function": "function_3000",
            "instruction_address": 0x3000,
            "address": 0x8010,
            "operation": "read",
            "caller_address": 0x1000,
            "callsite_address": 0x1004,
            "arguments": [{"slot": 0, "value": 0x8010}],
            "snapshot_reads": [{"address": 0x8000, "size": 4, "value": 0x8010}],
            "return_calls": [
                {"caller": 0x1000, "instruction": 0x1000, "callee": 0x2000, "return_value": 0x8010}
            ],
        },
        {
            "function_address": 0x3000,
            "function": "function_3000",
            "instruction_address": 0x3004,
            "address": 0x40000000,
            "operation": "read",
            "caller_address": 0x1000,
            "callsite_address": 0x1004,
            "arguments": [{"slot": 0, "value": 0x8010}],
            "snapshot_reads": [
                {"address": 0x8000, "size": 4, "value": 0x8010},
                {"address": 0x8010, "size": 4, "value": 0x40000000},
            ],
            "return_calls": [
                {"caller": 0x1000, "instruction": 0x1000, "callee": 0x2000, "return_value": 0x8010}
            ],
        },
    ]
    assert result["outside_body_operations"] > 0


def test_ambiguous_values_cycles_and_unknown_parameters_are_not_guessed() -> None:
    function = _Function(0x1000, [], {0x1000})
    scanner = _scanner([function])
    ambiguous = _Operation(
        _CODE.MULTIEQUAL, 0x1000, _Node(1, constant=True), _Node(2, constant=True)
    )
    equal = _Operation(_CODE.MULTIEQUAL, 0x1000, _Node(1, constant=True), _Node(1, constant=True))
    cycle = _Operation(_CODE.COPY, 0x1000, _Node())
    cycle.inputs[0].operation = cycle
    assert scanner._evaluate(_Node(operation=ambiguous), function, ()) is None
    assert scanner._evaluate(_Node(operation=equal), function, ()).value == 1
    assert scanner._evaluate(_Node(operation=cycle), function, ()) is None
    assert scanner._evaluate(_Node(parameter=0), function, ()) is None
    outside = _Operation(_CODE.COPY, 0x9999, _Node(1, constant=True))
    assert scanner._evaluate(_Node(operation=outside), function, ()) is None


def test_scan_reports_exhausted_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    function = _Function(0x1000, [], {0x1000})
    monkeypatch.setattr(dataflow, "_MAX_EVALUATIONS", 0)
    result = _scanner([function]).scan()
    assert result["functions_scanned"] == 0
    assert result["truncation_reason"] == "expression evaluation limit reached"


def test_scan_reports_decompiler_failures() -> None:
    function = _Function(0x1000, [], {0x1000})
    scanner = _scanner([function])
    scanner._decompiler.decompileFunction = lambda *_: SimpleNamespace(
        decompileCompleted=lambda: False, getErrorMessage=lambda: "timed out"
    )
    result = scanner.scan()
    assert result["functions_scanned"] == 1
    assert result["failures"] == [{"function_address": 0x1000, "error": "timed out"}]
    assert result["references"] == []
