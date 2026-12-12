# 03 — Vector table and startup

## Objective

Identify the reset path, exception vectors, startup initialization and
possible bootloader/application transitions.

## Vector table candidates

A Cortex-M vector table commonly begins with:

1. Initial Main Stack Pointer value.
2. Reset handler address.
3. Architectural exception handler entries.
4. Device-specific interrupt handler entries.

Validate a candidate using alignment, plausible RAM stack pointer,
executable handler addresses, Thumb-state representation and consistency
with the memory map. Two plausible words alone are insufficient.

The vector table may be relocated or selected dynamically. Consult
`arm-cortex-m` for architectural VTOR and vector semantics.

## Reset and startup path

Trace from the reset handler. Possible stages include:

- Stack setup.
- Clock and power initialization.
- FPU setup where applicable.
- Copying initialized data from its load image into RAM.
- Clearing BSS.
- C/C++ runtime initialization and constructors.
- Vendor/system initialization.
- RTOS initialization.
- Application entry point.

The order and implementation vary. Reconstruct the actual path rather
than assuming a standard CMSIS startup file.

## Data initialization

For `.data`, identify the source image and destination range. For `.bss`,
identify the zeroing range. Check loops, helper calls and linker symbols.
Do not confuse a RAM destination with the Flash load address.

## Bootloader analysis

Investigate:

- Boot/application boundaries.
- Image headers and selection logic.
- Validation and version checks.
- Boot flags and recovery modes.
- Application vector table.
- Stack pointer reconfiguration.
- Vector table relocation.
- Branch/jump to application.

Verify the full transition sequence. Do not infer a secure boot chain
from the mere presence of a bootloader.

## Handler inventory

Create a table:

| Vector/IRQ | Handler address | Candidate name | Peripheral/source | Evidence | Confidence |
|---|---|---|---|---|---|

Differentiate architectural exceptions from device-specific IRQs.
Identify default handlers, weak aliases and handlers that appear unused.

## Deliverables

- Candidate vector table and validation evidence.
- Reset-to-application sequence.
- Memory initialization behavior.
- Bootloader/application relationship.
- Interrupt handler inventory.
- Unresolved startup questions.

Consult `arm-cortex-m` for vector table architectural details and
`10-interrupt-and-fault-analysis.md` for handler behavior.
For copy/zero and relocation analysis, see
[memory initialization](../../arm-cortex-m-memory-analysis/references/07-memory-initialization.md).
