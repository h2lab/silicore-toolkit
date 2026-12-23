# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded reconstruction of static addresses from Ghidra high P-code."""

from bisect import bisect_right
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from time import monotonic
from typing import Any, Literal

from ..llm.contracts import JsonObject, JsonValue

_MAX_DEPTH = 32
_MAX_EVALUATIONS = 2_000_000
_MAX_FUNCTIONS = 4096
_MAX_FUNCTION_OPS = 50_000
_MAX_RESULTS = 10_000
_MAX_TRACE_STEPS = 64
_MAX_CACHED_VALUES = 100_000
_MAX_SECONDS = 600
_DECOMPILE_SECONDS = 15


class _LimitReached(RuntimeError):
    pass


@dataclass(frozen=True)
class _Value:
    value: int
    reads: tuple[tuple[int, int, int], ...] = ()
    calls: tuple[tuple[int, int, int, int], ...] = ()
    parameters: tuple[int, ...] = ()


def _combine(value: int, inputs: Sequence[_Value]) -> _Value:
    reads = tuple(dict.fromkeys(read for item in inputs for read in item.reads))
    calls = tuple(dict.fromkeys(call for item in inputs for call in item.calls))
    parameters = tuple(dict.fromkeys(slot for item in inputs for slot in item.parameters))
    if len(reads) + len(calls) + len(parameters) > _MAX_TRACE_STEPS:
        raise _LimitReached("provenance step limit reached")
    return _Value(value, reads, calls, parameters)


class SnapshotReader:
    """Read only complete ranges from verified, non-overlapping image segments."""

    def __init__(
        self,
        segments: Sequence[tuple[int, int, Callable[[int, int], bytes]]],
        byteorder: Literal["little", "big"],
    ) -> None:
        if byteorder not in ("little", "big"):
            raise ValueError("unsupported snapshot byte order")
        self._segments = sorted(segments, key=lambda segment: segment[0])
        self._starts = [segment[0] for segment in self._segments]
        self._byteorder = byteorder
        previous_end = 0
        for start, size, _ in self._segments:
            if start < previous_end or size <= 0 or start + size > 1 << 64:
                raise ValueError("invalid or overlapping snapshot segments")
            previous_end = start + size

    def read(self, address: int, size: int) -> _Value | None:
        """Return a value with its snapshot provenance, or None outside the snapshot."""
        if address < 0 or not 1 <= size <= 8 or address + size > 1 << 64:
            return None
        index = bisect_right(self._starts, address) - 1
        if index < 0:
            return None
        start, length, read = self._segments[index]
        if address + size > start + length:
            return None
        data = read(address - start, size)
        if len(data) != size:
            raise OSError("verified firmware segment ended during data-flow analysis")
        value = int.from_bytes(data, self._byteorder)
        return _Value(value, ((address, size, value),))


class GhidraDataflow:
    """Reconstruct constant P-code addresses with explicit snapshot provenance."""

    def __init__(
        self,
        program: Any,
        decompiler: Any,
        pcode: Any,
        monitor: Callable[[int], Any],
        snapshot: SnapshotReader,
    ) -> None:
        self._program = program
        self._decompiler = decompiler
        self._pcode = pcode
        self._monitor = monitor
        self._snapshot = snapshot
        self._cache: dict[int, tuple[Any, tuple[Any, ...]] | None] = {}
        self._values: dict[tuple[int, Any, tuple[_Value | None, ...]], _Value] = {}
        self._active: set[tuple[int, Any, tuple[_Value | None, ...]]] = set()
        self._failures: list[JsonObject] = []
        self._evaluations = 0
        self._unknown = 0
        self._outside_body = 0
        self._deadline = monotonic() + _MAX_SECONDS

    def _check_budget(self) -> None:
        self._evaluations += 1
        if self._evaluations > _MAX_EVALUATIONS:
            raise _LimitReached("expression evaluation limit reached")
        if monotonic() >= self._deadline:
            raise _LimitReached("data-flow analysis time limit reached")

    @staticmethod
    def _address(address: Any) -> int:
        return int(address.getOffset()) & ((1 << 64) - 1)

    def _function(self, address: int) -> tuple[Any, tuple[Any, ...]] | None:
        if address in self._cache:
            return self._cache[address]
        if len(self._cache) >= _MAX_FUNCTIONS:
            raise _LimitReached("function limit reached")
        self._check_budget()
        space = self._program.getAddressFactory().getDefaultAddressSpace()
        function = self._program.getFunctionManager().getFunctionAt(
            space.getAddress(f"0x{address:x}")
        )
        if function is None:
            self._cache[address] = None
            return None
        remaining = max(1, min(_DECOMPILE_SECONDS, int(self._deadline - monotonic())))
        result = self._decompiler.decompileFunction(function, remaining, self._monitor(remaining))
        if not result.decompileCompleted() or result.getHighFunction() is None:
            self._failures.append(
                {"function_address": address, "error": str(result.getErrorMessage())[:256]}
            )
            self._cache[address] = None
            return None
        iterator = result.getHighFunction().getPcodeOps()
        operations: list[Any] = []
        while iterator.hasNext():
            if len(operations) % 256 == 0:
                self._check_budget()
            if len(operations) >= _MAX_FUNCTION_OPS:
                raise _LimitReached("per-function P-code operation limit reached")
            operations.append(iterator.next())
        result_value = (function, tuple(operations))
        self._cache[address] = result_value
        return result_value

    def _inside(self, function: Any, operation: Any) -> bool:
        address = operation.getSeqnum().getTarget()
        if address is None or not function.getBody().contains(address):
            self._outside_body += 1
            return False
        return True

    def _memory_space(self, operation: Any) -> bool:
        space_id = int(operation.getInput(0).getOffset())
        factory = self._program.getAddressFactory()
        return bool(factory.getAddressSpace(space_id) == factory.getDefaultAddressSpace())

    def _evaluate(
        self, node: Any, function: Any, arguments: tuple[_Value | None, ...], depth: int = 0
    ) -> _Value | None:
        self._check_budget()
        size = int(node.getSize())
        if depth >= _MAX_DEPTH or not 1 <= size <= 8:
            self._unknown += 1
            return None
        key = (self._address(function.getEntryPoint()), node, arguments)
        if key in self._values:
            return self._values[key]
        if key in self._active:
            self._unknown += 1
            return None
        self._active.add(key)
        try:
            value = self._evaluate_node(node, function, arguments, size, depth)
        finally:
            self._active.remove(key)
        if value is not None and len(self._values) < _MAX_CACHED_VALUES:
            self._values[key] = value
        return value

    def _evaluate_node(
        self,
        node: Any,
        function: Any,
        arguments: tuple[_Value | None, ...],
        size: int,
        depth: int,
    ) -> _Value | None:
        mask = (1 << (size * 8)) - 1
        if node.isConstant():
            return _Value(int(node.getOffset()) & mask)
        high = node.getHigh()
        if node.isInput() and isinstance(high, self._pcode.HighParam):
            slot = int(high.getSlot())
            if 0 <= slot < len(arguments) and arguments[slot] is not None:
                value = arguments[slot]
                assert value is not None
                return _Value(value.value & mask, value.reads, value.calls, value.parameters)
            self._unknown += 1
            return None
        address = node.getAddress()
        if address.isMemoryAddress():
            if (
                address.getAddressSpace()
                != self._program.getAddressFactory().getDefaultAddressSpace()
            ):
                self._unknown += 1
                return None
            snapshot_value = self._snapshot.read(self._address(address), size)
            if snapshot_value is None:
                self._unknown += 1
            return snapshot_value
        operation = node.getDef()
        if operation is None or not self._inside(function, operation):
            self._unknown += 1
            return None
        code = self._pcode.PcodeOp
        opcode = int(operation.getOpcode())
        if opcode == code.CALL:
            return self._evaluate_call(operation, function, arguments, size, depth + 1)
        if opcode == code.LOAD:
            if not self._memory_space(operation):
                self._unknown += 1
                return None
            pointer = self._evaluate(operation.getInput(1), function, arguments, depth + 1)
            loaded = self._snapshot.read(pointer.value, size) if pointer is not None else None
            if pointer is None or loaded is None:
                self._unknown += 1
                return None
            return _combine(loaded.value, (pointer, loaded))
        if opcode not in (
            code.COPY,
            code.CAST,
            code.INT_ZEXT,
            code.INT_ADD,
            code.PTRSUB,
            code.INT_MULT,
            code.INT_AND,
            code.PTRADD,
            code.SUBPIECE,
            code.MULTIEQUAL,
        ):
            self._unknown += 1
            return None
        inputs = [
            self._evaluate(operation.getInput(index), function, arguments, depth + 1)
            for index in range(int(operation.getNumInputs()))
        ]
        if not inputs or any(item is None for item in inputs):
            self._unknown += 1
            return None
        known = [item for item in inputs if item is not None]
        values = [item.value for item in known]
        result: int | None = None
        if opcode in (code.COPY, code.CAST, code.INT_ZEXT) and len(values) == 1:
            result = values[0]
        elif opcode in (code.INT_ADD, code.PTRSUB) and len(values) == 2:
            result = values[0] + values[1]
        elif opcode == code.INT_MULT and len(values) == 2:
            result = values[0] * values[1]
        elif opcode == code.INT_AND and len(values) == 2:
            result = values[0] & values[1]
        elif opcode == code.PTRADD and len(values) == 3:
            result = values[0] + values[1] * values[2]
        elif opcode == code.SUBPIECE and len(values) == 2 and values[1] < 8:
            result = values[0] >> (values[1] * 8)
        elif opcode == code.MULTIEQUAL and len(set(values)) == 1:
            result = values[0]
        if result is None:
            self._unknown += 1
            return None
        return _combine(result & mask, known)

    def _evaluate_call(
        self,
        operation: Any,
        function: Any,
        arguments: tuple[_Value | None, ...],
        size: int,
        depth: int,
    ) -> _Value | None:
        target = operation.getInput(0)
        target_address = target.getAddress()
        if (
            not target_address.isMemoryAddress()
            or target_address.getAddressSpace()
            != self._program.getAddressFactory().getDefaultAddressSpace()
        ):
            self._unknown += 1
            return None
        if int(operation.getNumInputs()) > _MAX_TRACE_STEPS + 1:
            raise _LimitReached("call argument limit reached")
        callee_address = self._address(target_address)
        callee = self._function(callee_address)
        if callee is None:
            self._unknown += 1
            return None
        values = tuple(
            self._evaluate(operation.getInput(index), function, arguments, depth + 1)
            for index in range(1, int(operation.getNumInputs()))
        )
        returned: list[_Value] = []
        for candidate in callee[1]:
            if int(candidate.getOpcode()) != self._pcode.PcodeOp.RETURN:
                continue
            if not self._inside(callee[0], candidate) or int(candidate.getNumInputs()) != 2:
                self._unknown += 1
                return None
            value = self._evaluate(candidate.getInput(1), callee[0], values, depth + 1)
            if value is None:
                return None
            returned.append(value)
        if not returned or len({value.value for value in returned}) != 1:
            self._unknown += 1
            return None
        result = _combine(returned[0].value & ((1 << (size * 8)) - 1), returned)
        call = (
            self._address(function.getEntryPoint()),
            self._address(operation.getSeqnum().getTarget()),
            callee_address,
            result.value,
        )
        return _combine(result.value, (result, _Value(result.value, calls=(call,))))

    def scan(self) -> JsonObject:
        """Scan local and one-call-context accesses and report explicit limitations."""
        results: list[JsonObject] = []
        seen: set[tuple[int, int, int, str, int | None, int | None]] = set()
        scanned = 0
        calls = 0
        reason: str | None = None
        manager = self._program.getFunctionManager()
        total = int(manager.getFunctionCount())
        iterator = manager.getFunctions(True)
        try:
            while iterator.hasNext():
                if scanned >= _MAX_FUNCTIONS:
                    raise _LimitReached("function limit reached")
                function = iterator.next()
                address = self._address(function.getEntryPoint())
                current = self._function(address)
                if current is None:
                    scanned += 1
                    continue
                self._scan_accesses(current, (), None, results, seen)
                for operation in current[1]:
                    self._check_budget()
                    if int(operation.getOpcode()) != self._pcode.PcodeOp.CALL:
                        continue
                    if not self._inside(function, operation):
                        continue
                    target = operation.getInput(0).getAddress()
                    if (
                        not target.isMemoryAddress()
                        or target.getAddressSpace()
                        != self._program.getAddressFactory().getDefaultAddressSpace()
                    ):
                        continue
                    callee = self._function(self._address(target))
                    if callee is None:
                        continue
                    calls += 1
                    if int(operation.getNumInputs()) > _MAX_TRACE_STEPS + 1:
                        raise _LimitReached("call argument limit reached")
                    raw_arguments = tuple(
                        self._evaluate(operation.getInput(index), function, (), 0)
                        for index in range(1, int(operation.getNumInputs()))
                    )
                    arguments = tuple(
                        (
                            _Value(value.value, value.reads, value.calls, (index,))
                            if value is not None
                            else None
                        )
                        for index, value in enumerate(raw_arguments)
                    )
                    if not any(value is not None for value in arguments):
                        continue
                    context = (address, self._address(operation.getSeqnum().getTarget()))
                    self._scan_accesses(callee, arguments, context, results, seen)
                scanned += 1
        except _LimitReached as error:
            reason = str(error)
        return {
            "references": list[JsonValue](results),
            "functions_total": total,
            "functions_scanned": scanned,
            "calls_examined": calls,
            "unresolved_expressions": self._unknown,
            "outside_body_operations": self._outside_body,
            "failures": list[JsonValue](self._failures),
            "truncation_reason": reason,
        }

    def _scan_accesses(
        self,
        current: tuple[Any, tuple[Any, ...]],
        arguments: tuple[_Value | None, ...],
        context: tuple[int, int] | None,
        results: list[JsonObject],
        seen: set[tuple[int, int, int, str, int | None, int | None]],
    ) -> None:
        function, operations = current
        function_address = self._address(function.getEntryPoint())
        code = self._pcode.PcodeOp
        for operation in operations:
            self._check_budget()
            opcode = int(operation.getOpcode())
            if opcode not in (code.LOAD, code.STORE) or not self._inside(function, operation):
                continue
            if not self._memory_space(operation):
                continue
            value = self._evaluate(operation.getInput(1), function, arguments)
            if value is None or (
                not value.reads and not value.calls if context is None else not value.parameters
            ):
                continue
            instruction = self._address(operation.getSeqnum().getTarget())
            kind = "read" if opcode == code.LOAD else "write"
            caller, callsite = context if context is not None else (None, None)
            key = (function_address, instruction, value.value, kind, caller, callsite)
            if key in seen:
                continue
            if len(results) >= _MAX_RESULTS:
                raise _LimitReached("indirect reference limit reached")
            seen.add(key)
            results.append(
                {
                    "function_address": function_address,
                    "function": str(function.getName()),
                    "instruction_address": instruction,
                    "address": value.value,
                    "operation": kind,
                    "caller_address": caller,
                    "callsite_address": callsite,
                    "arguments": [
                        {"slot": slot, "value": argument.value}
                        for slot in value.parameters
                        if (argument := arguments[slot]) is not None
                    ],
                    "snapshot_reads": [
                        {"address": address, "size": size, "value": read_value}
                        for address, size, read_value in value.reads
                    ],
                    "return_calls": [
                        {
                            "caller": source,
                            "instruction": site,
                            "callee": target,
                            "return_value": returned,
                        }
                        for source, site, target, returned in value.calls
                    ],
                }
            )
