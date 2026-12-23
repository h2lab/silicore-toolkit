# 09 — Dynamic analysis with GDB

## Objective

Validate static hypotheses using a connected target while preserving
device state and avoiding unintended hardware effects.

## Establish a baseline

Record:

- Target identity and core.
- Debug probe/backend.
- Current run/halt/reset state.
- PC, LR, SP and xPSR.
- Relevant general and special registers.
- Memory map and debug capabilities.
- Current fault state, if any.

Do not reset automatically. A reset can destroy evidence or change
persistent/external state.

## Breakpoint analysis

Use breakpoints at carefully selected function entries, exits, state
transitions, peripheral initialization routines and error paths.

At a stop, inspect only relevant registers and memory. Compare arguments,
return values and side effects against the static interpretation.

## Watchpoints

Use hardware watchpoints where supported for important variables,
buffer indices, flags and selected registers whose access is safe.

Check comparator count, supported widths, alignment and read/write
capabilities. Avoid watchpoints on volatile peripheral locations unless
their behavior is understood.

## Snapshot comparison

Capture small, targeted RAM ranges at meaningful points. Compare state
before and after a function or event. Account for concurrent task,
interrupt and DMA activity; changes may not be attributable to the
currently stopped instruction alone.

## DWT and trace

Where supported, inspect cycle counting, data watchpoints, PC sampling
and trace capabilities. Confirm the specific core implementation and
debug configuration. Do not assume all Cortex-M devices expose the same
features.

## silicore-toolkit

Prefer toolkit-native GDB inspection and analysis features when present.
Inspect installed command help and version first. Do not invent command
names or assume optional features are installed.

When the Silicore dashboard drives the session, establish firmware/ELF
identity first with the `firmware_identity_check` agent tool: it compares
the loaded ELF's loadable regions and symbol addresses against bytes read
back from the target and yields an explicit confirmed / partial /
divergent / unverifiable verdict. Static conclusions transfer to the live
target only for the regions it confirmed; a local ELF hash alone does not
establish what is running.

## Safety

Resuming execution can activate actuators, transmit data, trigger DMA,
change persistent state or interact with external equipment. Obtain
approval before potentially disruptive actions. Programming/erasing
Flash requires explicit authorization.

## Dynamic observation log

| Stop/event | PC/function | Registers/memory observed | Interpretation | Confidence |
|---|---|---|---|---|

Record exact commands and conditions so the observation can be repeated.
For memory-specific runtime inspection and corruption analysis, see
[runtime memory analysis](../../arm-cortex-m-memory-analysis/references/04-runtime-memory-analysis.md)
and [memory corruption](../../arm-cortex-m-memory-analysis/references/10-memory-corruption.md).
