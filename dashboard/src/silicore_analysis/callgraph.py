# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded call-graph candidates between static inputs and sensitive operations."""

from collections import defaultdict, deque
from dataclasses import dataclass

from .model import DataFlowPath, FirmwareAnalysis, InputSource, SensitiveOperation

_MAX_FUNCTIONS = 4096
_MAX_CALLS = 50_000
_MAX_POINTS = 50_000
_MAX_STATES = 20_000
_MAX_PATHS = 5000
_MAX_DEPTH = 8
_MAX_UNMAPPED_SAMPLES = 32
_PATH_LIMITATIONS = (
    "Static call-graph connectivity or co-location only; call order, branch feasibility, "
    "execution and data dependency are not established.",
    "Only provider-resolved call targets at exact exported function entries are followed; "
    "unresolved indirect calls, returns to callers and unexported functions are not traced.",
)


@dataclass(frozen=True)
class UnmappedCall:
    """A provider call whose target has no exported function entry."""

    function_address: int
    instruction_address: int
    target_address: int


@dataclass(frozen=True)
class CallPathScan:
    """Bounded call-connectivity candidates and explicit coverage limitations."""

    paths: tuple[DataFlowPath, ...]
    functions_total: int
    calls_total: int
    states_examined: int
    unmapped_count: int | None
    unmapped_samples: tuple[UnmappedCall, ...]
    cyclic_edges: int | None
    truncation_reasons: tuple[str, ...]


def _source_key(source: InputSource) -> tuple[int, int, str, str, int]:
    return (
        source.function_address,
        source.instruction_address,
        source.kind,
        source.target_name or "",
        source.target_address if source.target_address is not None else -1,
    )


def _sink_key(sink: SensitiveOperation) -> tuple[int, int, str, str, int, str]:
    return (
        sink.function_address,
        sink.instruction_address,
        sink.kind,
        sink.target_name or "",
        sink.target_address if sink.target_address is not None else -1,
        sink.reference_kind or "",
    )


def discover_call_paths(analysis: FirmwareAnalysis) -> CallPathScan:
    """Find bounded call-graph candidates without asserting a data flow.

    Candidates associate an input's containing function with operations in that
    function or functions reached through provider-resolved call references. They do
    not establish that the source precedes the sink or that any value passes
    between them. The original analysis and its existing paths are unchanged.

    Parameters
    ----------
    analysis : FirmwareAnalysis
        Analysis whose input and operation candidates have already been discovered.

    Returns
    -------
    CallPathScan
        Candidates with call-site provenance, bounded coverage and limitations.

    Raises
    ------
    ValueError
        If function entry addresses are ambiguous or a point has no containing function.
    """
    functions = analysis.functions
    calls_total = sum(len(function.calls) for function in functions)
    if len(functions) > _MAX_FUNCTIONS or calls_total > _MAX_CALLS:
        return CallPathScan(
            (), len(functions), calls_total, 0, None, (), None, ("graph limit reached",)
        )
    if len(analysis.input_sources) + len(analysis.sensitive_operations) > _MAX_POINTS:
        return CallPathScan(
            (), len(functions), calls_total, 0, None, (), None, ("point limit reached",)
        )
    entries = {function.start for function in functions}
    if len(entries) != len(functions):
        raise ValueError("call graph contains duplicate function entry addresses")
    if any(point.function_address not in entries for point in analysis.input_sources) or any(
        point.function_address not in entries for point in analysis.sensitive_operations
    ):
        raise ValueError("call graph point references an unknown function")

    edges: dict[int, set[tuple[int, int]]] = defaultdict(set)
    unmapped: set[tuple[int, int, int]] = set()
    for function in functions:
        for call in function.calls:
            if call.target in entries:
                edges[function.start].add((call.source, call.target))
            else:
                unmapped.add((function.start, call.source, call.target))
    sinks: dict[int, list[SensitiveOperation]] = defaultdict(list)
    for sink in sorted(set(analysis.sensitive_operations), key=_sink_key):
        sinks[sink.function_address].append(sink)

    paths: list[DataFlowPath] = []
    reasons: set[str] = set()
    states_scheduled = 0
    states_examined = 0
    cycles = 0
    stopped = False
    for source in sorted(set(analysis.input_sources), key=_source_key):
        if states_scheduled >= _MAX_STATES:
            reasons.add("call-graph state limit reached")
            break
        queue: deque[tuple[int, tuple[int, ...], tuple[int, ...]]] = deque(
            [(source.function_address, (source.function_address,), ())]
        )
        states_scheduled += 1
        while queue and not stopped:
            current, function_path, callsites = queue.popleft()
            states_examined += 1
            for sink in sinks[current]:
                if len(paths) >= _MAX_PATHS:
                    reasons.add("candidate path limit reached")
                    stopped = True
                    break
                paths.append(
                    DataFlowPath(source, sink, function_path, callsites, "call", _PATH_LIMITATIONS)
                )
            if stopped:
                break
            for callsite, target in sorted(edges[current]):
                if target in function_path:
                    cycles += 1
                    continue
                if len(callsites) >= _MAX_DEPTH:
                    reasons.add("call depth limit reached")
                    continue
                if states_scheduled >= _MAX_STATES:
                    reasons.add("call-graph state limit reached")
                    stopped = True
                    break
                queue.append((target, (*function_path, target), (*callsites, callsite)))
                states_scheduled += 1
        if stopped:
            break
    unmapped_sorted = sorted(unmapped)
    return CallPathScan(
        tuple(paths),
        len(functions),
        calls_total,
        states_examined,
        len(unmapped_sorted),
        tuple(UnmappedCall(*item) for item in unmapped_sorted[:_MAX_UNMAPPED_SAMPLES]),
        cycles,
        tuple(sorted(reasons)),
    )
