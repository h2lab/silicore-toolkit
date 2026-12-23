# 02 — Firmware memory layout

## Objective

Reconstruct the relationship between the firmware image, load addresses,
runtime memory and memory-mapped hardware.

## Address concepts

Keep these concepts separate:

- File offset: byte position inside the input file.
- ELF virtual address: address represented by an ELF section or segment.
- Physical/load address: location from which bytes are loaded, where
  represented by the format.
- Runtime address: address used while the firmware executes.
- Execution address: address from which instructions are fetched.

For raw binaries, the base address may be absent and must be established
from external evidence or carefully validated hypotheses.

## Region classification

Potential regions include internal Flash, SRAM, TCM, backup SRAM, external
Flash/RAM, boot ROM, system memory, peripheral MMIO and core system control
space. Their presence and boundaries are MCU-specific.

For each region, record start, end, classification, source, access
properties and confidence. Do not invent boundaries.

## ELF analysis

Inspect program headers and loadable segments before relying on section
names. Compare section-to-segment mappings and identify gaps, overlapping
ranges and initialized data with distinct load and runtime addresses.

Distinguish:

- Executable code.
- Read-only data and literal pools.
- Initialized data copied into RAM.
- Zero-initialized data.
- No-load/reserved regions.
- Debug-only sections.
- Bootloader and application partitions, if supported by evidence.

## Raw image analysis

For BIN/HEX/dumps:

1. Establish candidate base addresses.
2. Search for plausible vector table candidates.
3. Check whether initial stack pointers fall in plausible RAM.
4. Check whether reset handler addresses fall in executable regions.
5. Compare code references and constants against candidate memory ranges.
6. Correlate with target memory discovery or device documentation.

Do not treat a plausible-looking address as proof by itself.

## Runtime memory discovery

When using silicore-toolkit, inspect the installed version and command
help, then use its supported memory discovery functionality. Determine
whether probing is read-only and whether any region may have side effects.

Avoid indiscriminate probing of peripheral space. Some reads can clear
status, consume FIFO data or otherwise change device state.

## Memory map table

| Start | End | Type | Purpose | Evidence | Confidence |
|---|---|---|---|---|---|
| | | | | | |

Use exact boundaries only when established. Mark estimated boundaries
explicitly.

## Validation

Cross-check the map against:

- ELF segments and linker metadata.
- Vector table and stack pointer.
- Code and literal references.
- SVD/device documentation.
- Target-reported memory regions.
- Observed runtime addresses.

## Next steps

Load `03-vector-table-and-startup.md` to identify the entry sequence, or
`08-peripheral-reverse-engineering.md` for MMIO regions.
For detailed memory-map validation, ELF placement and aliases, consult
[arm-cortex-m-memory-analysis](../../arm-cortex-m-memory-analysis/SKILL.md).
