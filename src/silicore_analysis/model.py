# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Provider-neutral representation of versioned firmware analysis results."""

from collections.abc import Mapping
from dataclasses import dataclass
import re
from typing import Literal, TypeAlias

_SHA256 = re.compile(r"[0-9a-f]{64}")
_INSTRUCTION_BYTES = re.compile(r"(?:[0-9a-f]{2})+")

InputSourceKind: TypeAlias = Literal[
    "network",
    "uart",
    "usb",
    "file",
    "application",
    "ipc",
    "kernel_exchange",
    "callback",
    "driver",
    "unknown",
]
SensitiveOperationKind: TypeAlias = Literal[
    "memory_access",
    "copy",
    "allocation",
    "persistent_write",
    "privileged_call",
    "control_flow_transfer",
]
DataFlowDependency: TypeAlias = Literal["data", "control", "call", "unknown"]


class AnalysisImportError(ValueError):
    """A provider result does not satisfy the supported analysis contract."""


@dataclass(frozen=True)
class ProgramInfo:
    """Architecture and address-space metadata for one analyzed firmware image."""

    name: str
    format: str
    language_id: str
    compiler_spec_id: str
    endianness: str
    image_base: int


@dataclass(frozen=True)
class Instruction:
    """One normalized instruction and its original provider disassembly."""

    address: int
    encoded_bytes: bytes
    mnemonic: str
    operands: tuple[str, ...]


@dataclass(frozen=True)
class MemoryReference:
    """A provider-resolved memory reference from one instruction."""

    source: int
    target: int
    kind: str


@dataclass(frozen=True)
class IndirectArgument:
    """A known argument in a reconstructed call context."""

    slot: int
    value: int


@dataclass(frozen=True)
class SnapshotRead:
    """A value read from the verified firmware snapshot."""

    address: int
    size: int
    value: int


@dataclass(frozen=True)
class ReturnCall:
    """A resolved call used in reconstructing an address."""

    caller: int
    instruction: int
    callee: int
    return_value: int


@dataclass(frozen=True)
class IndirectReference:
    """One reconstructed access and the assumptions used to resolve it."""

    function_address: int
    instruction_address: int
    address: int
    operation: Literal["read", "write"]
    caller_address: int | None
    callsite_address: int | None
    arguments: tuple[IndirectArgument, ...]
    snapshot_reads: tuple[SnapshotRead, ...]
    return_calls: tuple[ReturnCall, ...]


@dataclass(frozen=True)
class CallReference:
    """A call relationship observed by the provider."""

    source: int
    target: int
    target_name: str | None


@dataclass(frozen=True)
class BasicBlock:
    """A half-open control-flow block and its known successor addresses."""

    start: int
    end: int
    successors: tuple[int, ...]


@dataclass(frozen=True)
class FunctionAnalysis:
    """Provider-neutral analysis evidence for one function."""

    start: int
    end: int
    name: str
    instructions: tuple[Instruction, ...]
    memory_references: tuple[MemoryReference, ...]
    calls: tuple[CallReference, ...]
    basic_blocks: tuple[BasicBlock, ...]


@dataclass(frozen=True)
class InputSource:
    """A statically identified firmware input point.

    Attributes
    ----------
    kind : InputSourceKind
        Technical input category; it does not indicate attacker control.
    function_address : int
        Entry address of the function containing the input point.
    instruction_address : int
        Address of the input instruction or call site.
    target_name : str or None
        Provider-resolved input API or entry-point name, if available.
    target_address : int or None
        Provider-resolved API/callee address, not the input buffer address.
    """

    kind: InputSourceKind
    function_address: int
    instruction_address: int
    target_name: str | None
    target_address: int | None = None


@dataclass(frozen=True)
class SensitiveOperation:
    """A statically identified operation relevant to data-flow analysis.

    Attributes
    ----------
    kind : SensitiveOperationKind
        Technical operation category; it does not indicate a vulnerability.
    function_address : int
        Entry address of the function containing the operation.
    instruction_address : int
        Address of the operation or call site.
    target_name : str or None
        Provider-resolved operation name, if available.
    target_address : int or None
        Referenced memory address or provider-resolved call target.
    reference_kind : str or None
        Provider reference kind for a static memory reference.
    """

    kind: SensitiveOperationKind
    function_address: int
    instruction_address: int
    target_name: str | None
    target_address: int | None = None
    reference_kind: str | None = None


@dataclass(frozen=True)
class DataFlowPath:
    """Technical evidence connecting an input point to a sensitive operation.

    Attributes
    ----------
    source : InputSource
        Identified input point.
    sink : SensitiveOperation
        Identified sensitive operation.
    function_addresses : tuple[int, ...]
        Ordered function entry addresses along the candidate path.
    callsite_addresses : tuple[int, ...]
        Ordered call-site addresses for interprocedural edges.
    dependency : DataFlowDependency
        Observed relationship. ``call`` means static call connectivity, not data flow.
    limitations : tuple[str, ...]
        Unresolved conditions or analysis limitations for this path.
    """

    source: InputSource
    sink: SensitiveOperation
    function_addresses: tuple[int, ...]
    callsite_addresses: tuple[int, ...]
    dependency: DataFlowDependency
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class FirmwareAnalysis:
    """Imported analysis result bound to its provider and firmware digest."""

    provider: str
    image_id: str
    sha256: str
    program: ProgramInfo
    functions: tuple[FunctionAnalysis, ...]
    input_sources: tuple[InputSource, ...] = ()
    sensitive_operations: tuple[SensitiveOperation, ...] = ()
    data_flow_paths: tuple[DataFlowPath, ...] = ()
    limitations: tuple[str, ...] = ()


def _object(
    value: object, path: str, keys: set[str], optional: set[str] | None = None
) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise AnalysisImportError(f"{path} must be a JSON object with string keys")
    missing = keys - value.keys()
    extra = value.keys() - keys - (optional or set())
    if missing:
        raise AnalysisImportError(
            f"{path} is missing required fields: {', '.join(sorted(missing))}"
        )
    if extra:
        raise AnalysisImportError(f"{path} contains unsupported fields: {', '.join(sorted(extra))}")
    return value


def _array(value: object, path: str) -> list[object]:
    if not isinstance(value, list):
        raise AnalysisImportError(f"{path} must be a JSON array")
    return value


def _string(value: object, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AnalysisImportError(f"{path} must be a non-empty string")
    return value


def _integer(value: object, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise AnalysisImportError(f"{path} must be a non-negative integer")
    return value


def _strings(value: object, path: str) -> tuple[str, ...]:
    return tuple(
        _string(item, f"{path}[{index}]") for index, item in enumerate(_array(value, path))
    )


def _parse_instruction(value: object, path: str) -> Instruction:
    fields = _object(value, path, {"address", "bytes", "mnemonic", "operands"})
    encoded = _string(fields["bytes"], f"{path}.bytes")
    if _INSTRUCTION_BYTES.fullmatch(encoded) is None:
        raise AnalysisImportError(f"{path}.bytes must contain lowercase hexadecimal byte pairs")
    return Instruction(
        address=_integer(fields["address"], f"{path}.address"),
        encoded_bytes=bytes.fromhex(encoded),
        mnemonic=_string(fields["mnemonic"], f"{path}.mnemonic"),
        operands=_strings(fields["operands"], f"{path}.operands"),
    )


def _parse_memory_reference(value: object, path: str) -> MemoryReference:
    fields = _object(value, path, {"source", "target", "kind"})
    return MemoryReference(
        source=_integer(fields["source"], f"{path}.source"),
        target=_integer(fields["target"], f"{path}.target"),
        kind=_string(fields["kind"], f"{path}.kind"),
    )


def _parse_call(value: object, path: str) -> CallReference:
    fields = _object(value, path, {"source", "target", "target_name"})
    target_name = fields["target_name"]
    if target_name is not None and (not isinstance(target_name, str) or not target_name.strip()):
        raise AnalysisImportError(f"{path}.target_name must be a non-empty string or null")
    return CallReference(
        source=_integer(fields["source"], f"{path}.source"),
        target=_integer(fields["target"], f"{path}.target"),
        target_name=target_name,
    )


def _parse_block(value: object, path: str) -> BasicBlock:
    fields = _object(value, path, {"start", "end", "successors"})
    start = _integer(fields["start"], f"{path}.start")
    end = _integer(fields["end"], f"{path}.end")
    if end <= start:
        raise AnalysisImportError(f"{path}.end must be greater than {path}.start")
    successors = tuple(
        _integer(item, f"{path}.successors[{index}]")
        for index, item in enumerate(_array(fields["successors"], f"{path}.successors"))
    )
    return BasicBlock(start, end, successors)


def _parse_function(value: object, path: str) -> FunctionAnalysis:
    fields = _object(
        value,
        path,
        {"start", "end", "name", "instructions", "memory_references", "calls", "basic_blocks"},
    )
    start = _integer(fields["start"], f"{path}.start")
    end = _integer(fields["end"], f"{path}.end")
    if end <= start:
        raise AnalysisImportError(f"{path}.end must be greater than {path}.start")
    return FunctionAnalysis(
        start=start,
        end=end,
        name=_string(fields["name"], f"{path}.name"),
        instructions=tuple(
            _parse_instruction(item, f"{path}.instructions[{index}]")
            for index, item in enumerate(_array(fields["instructions"], f"{path}.instructions"))
        ),
        memory_references=tuple(
            _parse_memory_reference(item, f"{path}.memory_references[{index}]")
            for index, item in enumerate(
                _array(fields["memory_references"], f"{path}.memory_references")
            )
        ),
        calls=tuple(
            _parse_call(item, f"{path}.calls[{index}]")
            for index, item in enumerate(_array(fields["calls"], f"{path}.calls"))
        ),
        basic_blocks=tuple(
            _parse_block(item, f"{path}.basic_blocks[{index}]")
            for index, item in enumerate(_array(fields["basic_blocks"], f"{path}.basic_blocks"))
        ),
    )


def import_provider_result(value: object) -> FirmwareAnalysis:
    """Import a provider result conforming to firmware-analysis schema version 1.

    Parameters
    ----------
    value : object
        JSON-compatible provider result.

    Returns
    -------
    FirmwareAnalysis
        Immutable, provider-neutral firmware and function evidence.

    Raises
    ------
    AnalysisImportError
        If the schema version, required fields, or field values are invalid.
    """
    result = _object(
        value,
        "result",
        {"schema_version", "provider", "input", "program", "functions"},
        {"limitations"},
    )
    schema_version = result["schema_version"]
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != 1
    ):
        raise AnalysisImportError("result.schema_version must be 1")
    provider = _string(result["provider"], "result.provider")

    image = _object(result["input"], "result.input", {"image_id", "sha256"})
    image_id = _string(image["image_id"], "result.input.image_id")
    digest = _string(image["sha256"], "result.input.sha256")
    if _SHA256.fullmatch(digest) is None:
        raise AnalysisImportError("result.input.sha256 must be lowercase SHA-256 hexadecimal")

    program = _object(
        result["program"],
        "result.program",
        {"name", "format", "language_id", "compiler_spec_id", "endianness", "image_base"},
    )
    endianness = _string(program["endianness"], "result.program.endianness")
    if endianness not in {"little", "big"}:
        raise AnalysisImportError("result.program.endianness must be 'little' or 'big'")
    program_info = ProgramInfo(
        name=_string(program["name"], "result.program.name"),
        format=_string(program["format"], "result.program.format"),
        language_id=_string(program["language_id"], "result.program.language_id"),
        compiler_spec_id=_string(program["compiler_spec_id"], "result.program.compiler_spec_id"),
        endianness=endianness,
        image_base=_integer(program["image_base"], "result.program.image_base"),
    )
    functions = tuple(
        _parse_function(item, f"result.functions[{index}]")
        for index, item in enumerate(_array(result["functions"], "result.functions"))
    )
    limitations = (
        _strings(result["limitations"], "result.limitations") if "limitations" in result else ()
    )
    if len(limitations) > 32 or any(len(item) > 1024 for item in limitations):
        raise AnalysisImportError("result.limitations exceeds its size limit")
    return FirmwareAnalysis(
        provider, image_id, digest, program_info, functions, limitations=limitations
    )
