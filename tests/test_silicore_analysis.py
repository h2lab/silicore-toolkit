# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Provider-neutral firmware result import and SVD correlation tests."""

from pathlib import Path

import pytest

from silicore_analysis import (
    AnalysisImportError,
    CorrelationError,
    IndirectArgument,
    IndirectReference,
    SnapshotRead,
    SvdLoadError,
    correlate_mmio,
    import_provider_result,
    load_svd_device,
)


def _provider_result(
    references: list[dict[str, object]] | None = None,
) -> dict[str, object]:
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
                "end": 0x08000004,
                "name": "read_gpio",
                "instructions": [
                    {
                        "address": 0x08000000,
                        "bytes": "6800",
                        "mnemonic": "ldr",
                        "operands": ["r0", "[r1]"],
                    }
                ],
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
                "calls": [],
                "basic_blocks": [{"start": 0x08000000, "end": 0x08000004, "successors": []}],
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


def test_v1_import_does_not_infer_input_or_data_flow_evidence() -> None:
    analysis = import_provider_result(_provider_result())

    assert analysis.input_sources == ()
    assert analysis.sensitive_operations == ()
    assert analysis.data_flow_paths == ()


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
