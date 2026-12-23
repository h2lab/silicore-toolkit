# 12 — Optimization

## Compiler flags that matter first

| Flag | Effect |
|---|---|
| `-mcpu=cortex-m4` (etc.) | Correct ISA + tuning; never omit |
| `-mthumb` | Required (implied by -mcpu on M-profile with recent GCC) |
| `-O2` / `-Os` | Speed / size. `-Og` for debugging, `-O0` only when unavoidable |
| `-mfpu=… -mfloat-abi=hard` | Hardware FP (see `09`) |
| `-ffunction-sections -fdata-sections` + `-Wl,--gc-sections` | Dead code removal |
| `-flto` | Cross-module inlining; test with map-file review |
| `-fno-math-errno -ffp-contract=fast` | Enables VSQRT/VFMA for sqrtf etc. |
| `-Wdouble-promotion -Wfloat-conversion` | Catch accidental soft-double |

Measure with `-Wl,-Map=out.map`, `arm-none-eabi-size`, and DWT.CYCCNT
(see `13`) — not intuition.

## `volatile`: required, insufficient, abused

- **Required** for: memory-mapped peripheral registers, variables shared
  with ISRs, variables modified by DMA/other masters, `setjmp`-crossing
  locals.
- **Insufficient** for atomicity: `volatile uint64_t` read in two
  instructions can tear under interrupt; read-modify-write
  (`flags |= BIT;`) is still interruptible. Use critical sections
  (PRIMASK/BASEPRI), LDREX/STREX, or C11 `<stdatomic.h>`.
- **Insufficient** for ordering versus other masters: pair with DMB/DSB
  (see `06`).
- **Abused** when sprinkled on ordinary data "to be safe": it blocks
  register allocation and vectorization. Scope it precisely.

## Data and memory placement

- Keep hot data in SRAM/DTCM, hot code in ITCM or cached flash; vendor
  attributes like `__attribute__((section(".itcm_text")))` + linker support.
- Flash wait states dominate on >80 MHz parts: enable the vendor
  prefetch/accelerator (ART, flash cache) and check the clock-init code.
- Align and size DMA buffers to cache lines (32 B) on M7/M85 (see `06`).
- Prefer `uint32_t`/`int32_t` loop counters and arithmetic: 8/16-bit types
  force extra UXTB/SXTH extensions.
- Struct layout: order members by decreasing size to avoid padding;
  `-Wpadded` audits.

## Control flow and loops

- Count **down** to zero: `SUBS` + `BNE` folds the comparison for free.
- Hot `switch`: dense case values let v7-M emit TBB/TBH tables; sparse
  values become compare chains.
- On v6-M (no hardware divide), replace `/` and `%` by shifts/multiplies
  (constant divisors are auto-strength-reduced; runtime divisors cost a
  libcall).
- Small functions in headers as `static inline`; let the compiler decide
  otherwise (`-Winline` noise is not a directive).
- Branches are cheap (1–3 cycles) on in-order M cores; branchless tricks
  from desktop CPUs rarely pay except via IT blocks the compiler already
  emits.

## Using the architecture

- CMSIS intrinsics beat hand-asm for portability: `__CLZ`, `__REV`,
  `__SSAT`, `__SMLAD`, `__LDREXW`…
- `[DSP]` kernels (filters, codecs): use CMSIS-DSP before writing custom
  SIMD; it already has M0/M4/M7/MVE-tuned paths.
- `memcpy`/`memset` from newlib are word-optimized; don't rewrite them,
  but do ensure 4-byte-aligned buffers so the fast path triggers.
- Constants: on v7+, MOVW/MOVT (2×32-bit ops, no load) vs literal pool
  (1 load, flash latency) — compilers choose well; in asm prefer
  `MOVW/MOVT` for Device-memory-adjacent code.

## Interrupt-latency-aware code

- Keep handlers short; defer to main loop/RTOS task (PendSV pattern, `07`).
- LDM/STM/PUSH of long register lists are interruptible-and-restartable
  (ICI bits) on v7-M, so they do not hurt latency; FP lazy stacking keeps
  FP-free handlers fast.
- Avoid disabling interrupts around long operations; use BASEPRI threshold
  masking where available.

## What not to do

- Don't hand-schedule assembly for M7 dual-issue based on guesses; measure
  with CYCCNT. Compiler scheduling is usually competitive.
- Don't enable `-ffast-math` globally on control code (NaN/∞ semantics
  vanish); scope it per-file for DSP kernels.
- Don't use `-O0` "for the release debug build": it changes timings enough
  to mask or create race conditions; use `-Og -g3`.
- Don't cast packed/unaligned buffers to `uint32_t*`: UB in C and faults
  on v6-M; use `memcpy` (compilers lower it to a plain LDR when legal).

## Agent watchpoints

- A "works at -O0, breaks at -O2" report is nearly always a missing
  `volatile` (ISR-shared flag) or UB (strict aliasing, out-of-bounds),
  not a compiler bug.
- Soft-float `double` promotion on M4 (see `09`) is the top silent
  performance killer in FP code.
- Check `-mcpu` reaches **all** translation units and the final link (it
  selects multilibs); a stray generic `-march=armv6-m` library drags in
  slow division helpers.
- `__attribute__((optimize(...)))` is unreliable in GCC; move the code to
  a separate file with its own flags instead.
