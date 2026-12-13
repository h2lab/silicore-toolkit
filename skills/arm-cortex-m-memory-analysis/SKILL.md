---
name: arm-cortex-m-memory-analysis
description: >
  In-depth memory analysis and diagnostics for ARM Cortex-M microcontrollers.
  Covers memory map reconstruction, physical and logical memory regions,
  ELF and linker layouts, runtime memory usage, stack and heap analysis,
  memory initialization, MPU/SAU protection, Flash and non-volatile memory,
  memory access faults and corruption diagnostics.
  Use when investigating memory organization, placement, consumption,
  accessibility, protection, initialization or corruption on Cortex-M targets.
---

# ARM Cortex-M — Memory Analysis

## Purpose

Provide a systematic methodology for analyzing the memory architecture
and memory usage of ARM Cortex-M firmware, both statically and at runtime.

The skill focuses on understanding where memory is located, how it is
mapped, how firmware uses it, and whether accesses and allocations are valid.

It complements:
- `arm-cortex-m`: architectural mechanisms and instruction semantics.
- `arm-cortex-m-reverse-engineering`: firmware behavior and binary analysis.

## Covered topics

1. Memory map reconstruction and validation.
2. Physical memory regions, aliases and address windows.
3. ELF sections, linker scripts, VMA and LMA.
4. Runtime memory usage and pointer analysis.
5. MSP, PSP and stack consumption.
6. Heap allocation and fragmentation.
7. Startup memory initialization and relocation.
8. MPU, SAU and memory access permissions.
9. Flash, OTP and non-volatile memory organization.
10. Memory corruption and invalid accesses.
11. Cortex-M memory-related fault diagnostics.
12. RTOS task stacks and memory isolation.
13. Memory usage metrics and reporting.

## Analysis methodology

For every memory investigation:

1. Identify the Cortex-M profile and target MCU when possible.
2. Collect available ELF, linker script, SVD and debug-server metadata.
3. Reconstruct the memory map using independent evidence sources.
4. Distinguish declared regions, manufacturer hypotheses and runtime observations.
5. Correlate static memory placement with runtime addresses.
6. Evaluate memory accessibility and protection separately.
7. Identify inconsistencies, suspicious accesses and resource constraints.
8. Produce findings with evidence, confidence and limitations.

## Silicore Toolkit integration

Prefer existing toolkit commands and APIs over manual probing.

Relevant commands include:

- `memmap discover`
- `memmap show`
- `memmap bases`
- `memmap probe`
- `memmap report`
- GDB memory examination commands.
- ELF section and symbol inspection.
- DAP and SVD inspection where relevant.
- The `firmware_identity_check` dashboard agent tool, to confirm that the
  analyzed ELF matches the target flash before correlating static placement
  with runtime observations.

Do not assume that a successful memory read proves write or execute
permissions.

Do not interpret failed reads as definitive proof of memory protection.

Never infer physical memory capacity from a manufacturer address window
or an ELF section inventory alone.

## Safety rules

- Never perform unrestricted address-space scans.
- Never assume MMIO reads are side-effect-free.
- Respect the memory map and existing probe limits.
- Require explicit approval for potentially unsafe memory operations.
- Never modify target memory during a diagnostic-only investigation.
- Distinguish CPU access permissions from debug-port accessibility.
- Report uncertainty and conflicting evidence explicitly.

## Output expectations

Memory analysis reports should include:

- Memory region and address range.
- Region type and evidence source.
- Physical versus logical mapping assessment.
- Static and runtime usage.
- Access observations.
- Protection status, if independently established.
- Detected anomalies.
- Confidence level and unresolved questions.
- Recommended next diagnostic steps.
