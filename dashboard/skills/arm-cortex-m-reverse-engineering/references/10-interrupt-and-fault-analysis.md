# 10 — Interrupt and fault analysis

## Objective

Reconstruct interrupt behavior, exception context and fault causes.

## Interrupt inventory

Correlate the vector table with NVIC enable/pending state, priority
configuration, peripheral interrupt enables and observed handler
execution. An enabled IRQ is not proof that it has occurred.

Create a table of vector/IRQ number, handler, source peripheral,
priority, shared state and confidence.

## Handler reconstruction

For each important handler, identify entry, register and memory accesses,
peripheral status handling, shared variables, called functions and exit
behavior. Identify default handlers and weak aliases.

## Shared state and concurrency

Investigate data shared between thread/main context, ISRs, RTOS tasks
and DMA. Look for critical sections, interrupt masking, atomic accesses,
volatile declarations where recoverable, producer/consumer buffers and
possible race conditions.

A single machine instruction does not automatically make a higher-level
operation atomic or race-free.

## Fault sources

Investigate HardFault, MemManage, BusFault, UsageFault and SecureFault
where implemented. Collect relevant SCB registers when available:

- CFSR
- HFSR
- MMFAR
- BFAR
- AFSR
- SHCSR

Preserve the fault state before reset.

## Exception frame reconstruction

Determine the active stack (MSP/PSP), EXC_RETURN value, basic or extended
frame, floating-point context, lazy stacking and possible nested
exceptions. Consult `arm-cortex-m` for precise architectural frame and
EXC_RETURN semantics.

Do not assume the stacked PC is valid if stack corruption or an
incomplete frame is possible.

## Fault workflow

1. Preserve target state.
2. Collect core registers and SCB fault status.
3. Identify the likely exception frame and stack.
4. Recover stacked PC/LR and relevant registers.
5. Disassemble the faulting instruction.
6. Identify the memory or execution operation.
7. Correlate the address with the memory map.
8. Reconstruct the caller/context.
9. Consider stack corruption, invalid pointers, permissions, bus errors,
   alignment and peripheral effects.
10. Record root-cause confidence and alternative explanations.

Do not reset before evidence collection. Do not claim a definitive root
cause when the available frame or status is ambiguous.

For memory-specific fault interpretation, see
[memory fault diagnostics](../../arm-cortex-m-memory-analysis/references/11-memory-fault-diagnostics.md).
