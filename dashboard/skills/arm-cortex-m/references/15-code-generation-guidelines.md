# 15 — Code-Generation Guidelines (Do / Don't)

Checklist the agent must apply when producing Cortex-M code (C or asm).

## Before writing anything

- **Do** identify the exact core and its options (FPU? DSP? TrustZone?) and
  state the assumption in the answer. Verify every instruction against
  `14-instruction-availability.md`.
- **Do** target ARMv6-M when the core is unknown.
- **Do** pick the right flags: `-mcpu=cortex-mXX -mthumb` (+ `-mfpu`/
  `-mfloat-abi` per `09`).

## Assembly — do

- Start every file with `.syntax unified`, `.cpu`/`.arch`, `.thumb` (`11`).
- Mark functions `.type name, %function` (or `.thumb_func`) and close with
  `.size`.
- Use the `S`-suffixed spellings (`MOVS`, `ADDS`, `LSLS`) for 16-bit
  flag-setting encodings — mandatory on v6-M.
- Respect AAPCS (`08`): preserve R4–R11, S16–S31, keep SP 8-byte aligned
  at calls, return with `BX LR` or `POP {..., pc}`.
- Insert `ISB` after `MSR CONTROL`, `DSB; ISB` after VTOR/MPU/FPU/SAU
  configuration changes (`06`).
- Place `.ltorg` after unconditional branches in long functions.
- Use numeric local labels (`1:`, `1b`, `1f`) in macros and inline asm.

## Assembly — don't

- Don't use IT blocks, CBZ/CBNZ, LDRD, negative/writeback addressing, CLZ,
  or 32-bit encodings on v6-M (and respect M23 limits, see `14`).
- Don't clobber a callee-saved register "just briefly" — exceptions see it.
- Don't write data below SP; no red zone exists.
- Don't branch to an address with bit 0 clear; don't build return
  addresses by hand without setting the Thumb bit.
- Don't reconstruct EXC_RETURN values; preserve LR from exception entry.

## C — do

- Use CMSIS: `NVIC_*`, `__disable_irq`, `__DSB`, intrinsics (`__REV`,
  `__SSAT`, `__LDREXW`) rather than magic addresses or inline asm.
- Declare ISR-shared variables `volatile` and make compound updates atomic
  (critical section or LDREX/STREX, `12`).
- Give handlers the exact vendor CMSIS names (`TIM2_IRQHandler`) and keep
  them short; defer work via PendSV/flags (`07`).
- Use fixed-width types (`uint32_t`), `f`-suffixed float literals on
  SP-only FPUs, and `static inline` for small hot helpers.
- For DMA on cached cores (M7/M85): align buffers to 32 B and
  clean/invalidate explicitly, or map them non-cacheable (`06`).
- Enable and use stack-limit registers (MSPLIM/PSPLIM) on v8-M.

## C — don't

- Don't type-pun misaligned buffers through pointer casts — use `memcpy`.
- Don't call non-ISR-safe RTOS APIs from interrupts above the RTOS mask
  priority (BASEPRI threshold).
- Don't use `double` casually on `[FP]`-only parts (`09`).
- Don't busy-wait on peripheral flags without a timeout in production code.
- Don't assume bit-banding, BASEPRI, or hardware divide exist outside the
  cores that have them (`01`, `14`).

## Startup, linking, projects

- Vector table: initial MSP word first, handlers with Thumb bit (automatic
  for properly typed symbols), `KEEP()` in the linker script, VTOR-legal
  alignment (`06`, `11`).
- Reset handler order: init `.data` from flash, zero `.bss`, `SystemInit`
  (clocks, FPU enable), then `main`. Never touch globals before that.
- Build with `-ffunction-sections -fdata-sections -Wl,--gc-sections`
  and review the map file.
- One `-mcpu`/`-mfloat-abi` for every object and library in the link.

## Answer-quality rules for the agent

- Quote cycle counts only with a core qualifier and the word
  "approximately"; silicon integration changes them (`01`).
- When showing disassembly, use real encodings (verify 16-bit vs 32-bit
  forms, see `17`) or mark output as illustrative.
- When the user's code mixes profiles (e.g. IT block + "Cortex-M0"), flag
  the incompatibility explicitly before answering the main question.
- Prefer fixing the C and compiler flags over dropping to assembly;
  justify any asm with a measured or architectural reason.
