# 05 — Stack analysis

## Objective

Identify the stacks in use, measure their consumption, and detect
overflow, underflow and misconfiguration.

## Cortex-M stack model

- Two stack pointers: **MSP** (main) and **PSP** (process); `sp` is a
  banked alias selected by CONTROL.SPSEL and the current mode.
- Handler mode always uses MSP. Thread mode uses MSP or PSP.
- Bare-metal firmware commonly runs everything on MSP; an RTOS typically
  runs tasks on PSP and the kernel/ISRs on MSP.
- Stacks are full-descending: SP points to the last pushed word and
  decreases as the stack grows.
- Exception entry pushes a frame (basic or extended with FP state) on
  the *active* stack; see `arm-cortex-m` `07-exceptions-and-interrupts.md`
  for frame layout and EXC_RETURN.

Determine which stacks exist before measuring anything: read MSP, PSP
and CONTROL, and identify RTOS task stacks via `rtos show` when an RTOS
project is loaded (`12-rtos-memory-analysis.md`).

## Locating stack bounds

| Stack | Base/limit evidence |
|---|---|
| Main stack | Vector-table word 0 (initial top), linker symbols (`_estack`, `__StackLimit`), linker map |
| Task stacks | RTOS TCB fields, `rtos show task <identifier>`, allocation symbols |
| v8-M limits | MSPLIM/PSPLIM registers, when implemented (mainline; baseline has MSPLIM only in some configs) |

The initial SP in the vector table is the *top*; the limit (lowest valid
address) must come from the linker script, the RTOS or MSPLIM/PSPLIM.
Without a limit source, report the bound as unknown rather than assuming
"down to the next symbol".

## Measuring consumption

Two complementary measurements; report both and label them:

1. **Instantaneous depth**: `top_of_stack − SP` at the stop point. Valid
   only for that moment and that call path.
2. **High-water mark**: requires a known fill pattern (for example
   0xA5A5A5A5, RTOS-specific patterns, or zeroed stack) painted at
   startup. Scan from the limit upward for the first non-pattern word;
   consumption = top − first_overwritten. Only valid if the paint
   actually happened — verify the startup/RTOS code paints before
   trusting the mark.

Without painting, a high-water mark cannot be measured retroactively.
Do not present instantaneous depth as worst-case usage.

## Overflow detection

Evidence of stack overflow, strongest first:

1. v8-M: UsageFault with STKOF set (CFSR), or SP below MSPLIM/PSPLIM.
2. MPU guard region hit: MemManage fault with MMFAR just below the
   stack limit.
3. Fill pattern destroyed all the way to the limit (mark == full size —
   report as "at least full", the real peak may be beyond).
4. Corrupted data adjacent *below* the stack region, consistent with
   descending growth (`10-memory-corruption.md`).
5. A crash with SP outside the stack region.

On v6-M/v7-M without MPU guards there is **no hardware overflow
detection**; overflow silently corrupts whatever the linker placed below
the stack. Check what that is — it determines the failure signature.

## Common misconfigurations

- Initial SP (vector word 0) not matching the linker's intended top.
- Stack top not 8-byte aligned (AAPCS requires 8-byte alignment at call
  boundaries; exception entry aligns per CCR.STKALIGN).
- Main stack sized by a default linker-script value never reviewed.
- ISR stack budget ignored: all interrupt frames and handler locals land
  on MSP, on top of whatever thread was running (bare-metal) or the
  kernel stack (RTOS).
- Extended FP frames (up to 104 bytes with FPU, vs 32 basic) not
  budgeted; lazy stacking reserves the space regardless.

## Analysis record

| Stack | Top | Limit | Size | Depth now | High-water | Evidence | Margin assessment |
|---|---|---|---|---|---|---|---|

## Next steps

Load `12-rtos-memory-analysis.md` for per-task stacks, or
`11-memory-fault-diagnostics.md` when a stack-related fault is suspected.
