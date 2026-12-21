# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Provider-neutral firmware result import and SVD correlation tests."""

from dataclasses import replace
from pathlib import Path

import pytest

import silicore_analysis.callgraph as callgraph
from silicore_analysis import (
    AnalysisImportError,
    CallReference,
    CorrelationError,
    FirmwareAnalysis,
    FunctionAnalysis,
    IndirectArgument,
    IndirectReference,
    SnapshotRead,
    SvdLoadError,
    correlate_mmio,
    discover_call_paths,
    discover_static_inputs_and_operations,
    import_provider_result,
    load_svd_device,
)
from silicore_analysis.camelot import ExchangeArea, classify_call, compare_exchange_to_build


def _provider_result(
    references: list[dict[str, object]] | None = None,
    calls: tuple[tuple[int, int, str], ...] = (),
) -> dict[str, object]:
    call_records = [
        {"source": source, "target": target, "target_name": name} for source, target, name in calls
    ]
    instructions = [
        {
            "address": 0x08000000,
            "bytes": "6800",
            "mnemonic": "ldr",
            "operands": ["r0", "[r1]"],
        },
        *(
            {
                "address": source,
                "bytes": "f000",
                "mnemonic": "bl",
                "operands": [name],
            }
            for source, _, name in calls
        ),
    ]
    function_end = max((source + 2 for source, _, _ in calls), default=0x08000004)
    return {
        "schema_version": 1,
        "provider": "fixture",
        "input": {"image_id": "image-1", "sha256": "a" * 64},
        "program": {
            "name": "firmware",
            "format": "ELF",
            "language_id": "ARM:LE:32:v7",
            "compiler_spec_id": "default",
            "endianness": "little",
            "image_base": 0x08000000,
        },
        "functions": [
            {
                "start": 0x08000000,
                "end": function_end,
                "name": "read_gpio",
                "instructions": instructions,
                "memory_references": (
                    references
                    if references is not None
                    else [
                        {
                            "source": 0x08000000,
                            "target": 0x40000014,
                            "kind": "READ",
                        }
                    ]
                ),
                "calls": call_records,
                "basic_blocks": [{"start": 0x08000000, "end": function_end, "successors": []}],
            }
        ],
    }


def _svd_device(
    peripherals: dict[str, dict[str, object]] | None = None,
) -> dict[str, object]:
    return {
        "name": "ExampleDevice",
        "address_unit_bits": 8,
        "peripherals": (
            peripherals
            if peripherals is not None
            else {
                "GPIOA": {
                    "name": "GPIOA",
                    "base_address": 0x40000000,
                    "registers": [
                        {
                            "name": "ODR",
                            "address_offset": 0x14,
                            "size": 32,
                            "fields": [
                                {
                                    "name": "ODR0",
                                    "bit_offset": 0,
                                    "bit_width": 1,
                                    "access": "read-write",
                                }
                            ],
                        }
                    ],
                }
            }
        ),
    }


def test_import_and_correlate_resolved_indirect_reference() -> None:
    analysis = import_provider_result(_provider_result())

    profile = correlate_mmio(analysis, _svd_device())

    access = profile.functions[0].accesses[0]
    assert profile.schema_version == 1
    assert profile.image_id == "image-1"
    assert profile.svd_device == "ExampleDevice"
    assert access.instruction_address == 0x08000000
    assert access.address == 0x40000014
    assert access.operation == "read"
    assert access.peripheral_name == "GPIOA"
    assert access.register_name == "ODR"
    assert access.field_candidates[0].name == "ODR0"
    assert access.confidence == "high"
    assert "0x40000014" in access.evidence[0]
    activity = profile.functions[0].peripheral_activity[0]
    assert activity.peripheral_name == "GPIOA"
    assert activity.register_names == ("ODR",)
    assert (activity.read_count, activity.write_count) == (1, 0)
    assert profile.unmatched_references == ()


def test_static_discovery_classifies_known_api_and_memory_reference_candidates() -> None:
    analysis = discover_static_inputs_and_operations(
        import_provider_result(
            _provider_result(
                calls=(
                    (0x08000004, 0x08000100, "zephyr::zsock_recv"),
                    (0x08000006, 0x08000110, "sentry_uapi::copy_from_kernel"),
                    (0x08000008, 0x08000120, "read"),
                    (0x0800000A, 0x08000130, "memcpy"),
                    (0x0800000C, 0x08000140, "flash_area_write"),
                    (0x0800000E, 0x08000150, "malloc"),
                    (0x08000010, 0x08000160, "__sys_send_ipc"),
                    (0x08000012, 0x08000170, "longjmp"),
                )
            )
        )
    )

    assert [(source.kind, source.target_name) for source in analysis.input_sources] == [
        ("network", "zephyr::zsock_recv"),
        ("kernel_exchange", "sentry_uapi::copy_from_kernel"),
    ]
    assert {
        (
            operation.kind,
            operation.target_name,
            operation.reference_kind,
        )
        for operation in analysis.sensitive_operations
    } == {
        ("memory_access", None, "READ"),
        ("copy", "memcpy", None),
        ("allocation", "malloc", None),
        ("persistent_write", "flash_area_write", None),
        ("privileged_call", "__sys_send_ipc", None),
        ("control_flow_transfer", "longjmp", None),
    }
    assert analysis.data_flow_paths == ()


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("copy_from_kernel", ("kernel_exchange", ())),
        ("send_ipc", (None, ("privileged_call",))),
        ("get_process_handle", (None, ("privileged_call",))),
        ("__sys_send_ipc", (None, ("privileged_call",))),
        ("sysgate_log", (None, ("privileged_call",))),
        ("copy_to_kernel", (None, ())),
        ("unknown", (None, ())),
    ],
)
def test_camelot_call_classifier(name: str, expected: object) -> None:
    assert classify_call(name) == expected


def test_static_discovery_is_idempotent_with_camelot_calls() -> None:
    analysis = import_provider_result(
        _provider_result(
            calls=(
                (0x08000004, 0x08000100, "sentry_uapi::copy_from_kernel"),
                (0x08000006, 0x08000110, "sentry_uapi::send_ipc"),
            )
        )
    )
    discovered = discover_static_inputs_and_operations(analysis)

    assert discover_static_inputs_and_operations(discovered) == discovered
    assert [(source.kind, source.target_address) for source in discovered.input_sources] == [
        ("kernel_exchange", 0x08000100)
    ]
    assert ("privileged_call", "sentry_uapi::send_ipc") in {
        (operation.kind, operation.target_name) for operation in discovered.sensitive_operations
    }


def _call_graph_analysis() -> FirmwareAnalysis:
    def function(start: int, *calls: CallReference) -> FunctionAnalysis:
        return FunctionAnalysis(start, start + 0x20, f"function_{start:x}", (), (), calls, ())

    analysis = import_provider_result(_provider_result())
    return discover_static_inputs_and_operations(
        replace(
            analysis,
            functions=(
                function(
                    0x100,
                    CallReference(0x102, 0x900, "memcpy"),
                    CallReference(0x104, 0x910, "recv"),
                    CallReference(0x106, 0x200, "helper"),
                    CallReference(0x108, 0x300, "alternate"),
                ),
                function(
                    0x200,
                    CallReference(0x202, 0x920, "memcpy"),
                    CallReference(0x204, 0x100, "recursive"),
                ),
                function(0x300, CallReference(0x302, 0x200, "helper")),
                function(
                    0x400,
                    CallReference(0x402, 0x930, "memcpy"),
                    CallReference(0x404, 0x100, "caller"),
                ),
            ),
        )
    )


def test_call_graph_candidates_preserve_edges_and_do_not_assert_data_flow() -> None:
    analysis = _call_graph_analysis()
    scan = discover_call_paths(analysis)

    assert [
        (path.function_addresses, path.callsite_addresses, path.sink.instruction_address)
        for path in scan.paths
    ] == [
        ((0x100,), (), 0x102),
        ((0x100, 0x200), (0x106,), 0x202),
        ((0x100, 0x300, 0x200), (0x108, 0x302), 0x202),
    ]
    assert all(path.dependency == "call" for path in scan.paths)
    assert all("data dependency" in path.limitations[0] for path in scan.paths)
    assert scan.unmapped_count == 4 and scan.cyclic_edges == 2
    assert scan.truncation_reasons == ()
    assert analysis.data_flow_paths == ()
    reordered = replace(
        analysis,
        functions=tuple(
            replace(function, calls=tuple(reversed(function.calls)))
            for function in reversed(analysis.functions)
        ),
        input_sources=analysis.input_sources * 2,
        sensitive_operations=tuple(reversed(analysis.sensitive_operations)) * 2,
    )
    assert discover_call_paths(reordered) == scan


def test_call_graph_reports_limits_and_ambiguous_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    analysis = _call_graph_analysis()
    monkeypatch.setattr(callgraph, "_MAX_DEPTH", 1)
    scan = discover_call_paths(analysis)
    assert len(scan.paths) == 2 and scan.truncation_reasons == ("call depth limit reached",)
    monkeypatch.setattr(callgraph, "_MAX_PATHS", 1)
    scan = discover_call_paths(analysis)
    assert "candidate path limit reached" in scan.truncation_reasons
    duplicate = replace(analysis, functions=(*analysis.functions, analysis.functions[0]))
    with pytest.raises(ValueError, match="duplicate function entry"):
        discover_call_paths(duplicate)
    monkeypatch.setattr(callgraph, "_MAX_CALLS", 1)
    scan = discover_call_paths(analysis)
    assert scan.paths == () and scan.unmapped_count is None
    assert scan.truncation_reasons == ("graph limit reached",)


def test_call_graph_reports_state_and_point_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    analysis = _call_graph_analysis()
    monkeypatch.setattr(callgraph, "_MAX_STATES", 1)
    scan = discover_call_paths(analysis)
    assert scan.truncation_reasons == ("call-graph state limit reached",)
    assert scan.states_examined == 1
    monkeypatch.setattr(callgraph, "_MAX_POINTS", 1)
    scan = discover_call_paths(analysis)
    assert scan.truncation_reasons == ("point limit reached",)
    assert scan.unmapped_count is None and scan.cyclic_edges is None


@pytest.mark.parametrize("configured", [None, True, 0, "-1", "invalid"])
def test_camelot_exchange_rejects_invalid_configuration(configured: object) -> None:
    layout = {
        "regions": [{"name": "task", "type": "ram", "start_address": "0x2000", "size": "0x100"}]
    }
    with pytest.raises(ValueError, match="configured exchange size"):
        compare_exchange_to_build(
            ExchangeArea(0x2000, 0x2080),
            layout,
            {"CONFIG_SVC_EXCHANGE_AREA_LEN": configured},
            "task",
        )


def test_correlate_combines_reconstructed_contexts_and_unmatched_evidence() -> None:
    analysis = import_provider_result(_provider_result())
    reconstructed = IndirectReference(
        function_address=0x08000000,
        instruction_address=0x08000000,
        address=0x40000014,
        operation="write",
        caller_address=0x08000100,
        callsite_address=0x08000104,
        arguments=(IndirectArgument(0, 0x08000200),),
        snapshot_reads=(SnapshotRead(0x08000200, 4, 0x40000014),),
        return_calls=(),
    )
    unmatched = IndirectReference(
        function_address=0x08000000,
        instruction_address=0x08000000,
        address=0x50000000,
        operation="read",
        caller_address=None,
        callsite_address=None,
        arguments=(),
        snapshot_reads=(SnapshotRead(0x08000200, 4, 0x50000000),),
        return_calls=(),
    )

    profile = correlate_mmio(analysis, _svd_device(), (reconstructed, unmatched))

    direct, indirect = profile.functions[0].accesses
    assert direct.reconstruction is None
    assert indirect.reconstruction == reconstructed
    assert indirect.operation == "write"
    assert profile.functions[0].peripheral_activity[0].write_count == 1
    assert profile.unmatched_references[0].reconstruction == unmatched


def test_correlation_rejects_reconstruction_for_unknown_function() -> None:
    analysis = import_provider_result(_provider_result())
    reference = IndirectReference(1, 2, 3, "read", None, None, (), (), ())
    with pytest.raises(CorrelationError, match="unknown function"):
        correlate_mmio(analysis, _svd_device(), (reference,))


def test_correlation_preserves_ambiguous_registers_and_unmatched_references() -> None:
    analysis = import_provider_result(
        _provider_result(
            [
                {"source": 0x08000000, "target": 0x40000014, "kind": "WRITE"},
                {"source": 0x08000000, "target": 0x50000000, "kind": "DATA"},
            ]
        )
    )
    alias = {
        "GPIOA": {
            "name": "GPIOA",
            "base_address": 0x40000000,
            "registers": [
                {
                    "name": "ODR",
                    "address_offset": 0x14,
                    "size": 32,
                    "fields": [],
                }
            ],
        },
        "PORTA": {
            "name": "PORTA",
            "base_address": 0x40000000,
            "registers": [
                {
                    "name": "OUTPUT",
                    "address_offset": 0x14,
                    "size": 32,
                    "fields": [],
                }
            ],
        },
    }

    profile = correlate_mmio(analysis, _svd_device(alias))

    assert len(profile.functions[0].accesses) == 2
    assert {access.confidence for access in profile.functions[0].accesses} == {"low"}
    assert {access.operation for access in profile.functions[0].accesses} == {"write"}
    assert len(profile.unmatched_references) == 1
    assert profile.unmatched_references[0].address == 0x50000000


@pytest.mark.parametrize(
    ("kind", "counts"),
    [
        ("READ", (1, 0, 0, 0)),
        ("WRITE", (0, 1, 0, 0)),
        ("READ/WRITE", (0, 0, 1, 0)),
        ("DATA", (0, 0, 0, 1)),
    ],
)
def test_peripheral_activity_counts_reference_operations(
    kind: str, counts: tuple[int, int, int, int]
) -> None:
    analysis = import_provider_result(
        _provider_result([{"source": 0x08000000, "target": 0x40000014, "kind": kind}])
    )

    profile = correlate_mmio(analysis, _svd_device())

    activity = profile.functions[0].peripheral_activity[0]
    assert (
        activity.read_count,
        activity.write_count,
        activity.read_write_count,
        activity.unknown_count,
    ) == counts


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda result: result.update(schema_version=True), "schema_version must be 1"),
        (
            lambda result: result["functions"][0]["instructions"][0].update(bytes="0x6800"),
            "lowercase hexadecimal byte pairs",
        ),
    ],
)
def test_import_rejects_malformed_provider_results(mutate, message: str) -> None:
    result = _provider_result()
    mutate(result)

    with pytest.raises(AnalysisImportError, match=message):
        import_provider_result(result)


def test_correlation_rejects_non_byte_addressable_svd() -> None:
    device = _svd_device()
    device["address_unit_bits"] = 16

    with pytest.raises(CorrelationError, match="requires 8-bit addressable units"):
        correlate_mmio(import_provider_result(_provider_result()), device)


def test_svd_loader_resolves_derived_peripherals_and_bit_ranges(tmp_path: Path) -> None:
    svd_path = tmp_path / "device.svd"
    svd_path.write_text(
        """<device>
  <name>ExampleDevice</name>
  <peripherals>
    <peripheral>
      <name>GPIOA</name>
      <baseAddress>0x40000000</baseAddress>
      <registers>
        <register>
          <name>ODR</name>
          <addressOffset>0x14</addressOffset>
          <fields>
            <field>
              <name>ODR4_7</name>
              <bitRange>[7:4]</bitRange>
            </field>
          </fields>
        </register>
      </registers>
    </peripheral>
    <peripheral derivedFrom="GPIOA">
      <name>GPIOB</name>
      <baseAddress>0x50000000</baseAddress>
    </peripheral>
  </peripherals>
</device>
""",
        encoding="utf-8",
    )

    device = load_svd_device(svd_path)
    peripherals = device["peripherals"]
    assert isinstance(peripherals, dict)
    registers = peripherals["GPIOB"]["registers"]
    assert registers[0]["name"] == "ODR"
    assert registers[0]["fields"][0]["bit_offset"] == 4
    assert registers[0]["fields"][0]["bit_width"] == 4


def test_svd_loader_reports_malformed_xml(tmp_path: Path) -> None:
    svd_path = tmp_path / "invalid.svd"
    svd_path.write_text("<device>", encoding="utf-8")

    with pytest.raises(SvdLoadError, match="invalid SVD XML"):
        load_svd_device(svd_path)
