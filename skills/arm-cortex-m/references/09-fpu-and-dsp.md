# 09 — FPU and DSP Extensions

## FPU variants

| Core | FPU option | Registers | Precision |
|---|---|---|---|
| M4 | FPv4-SP-D16 | S0–S31 (= D0–D15 views, no D ops) | Single `[FP]` |
| M7 | FPv5-SP or FPv5-D16 | S0–S31 / D0–D15 | Single or single+double `[FP64]` |
| M33/M35P | FPv5-SP-D16 | S0–S31 | Single |
| M55/M85 | FPv5 + MVE-F | S0–S31 / D0–D15 / Q0–Q7 | Single + double + half |

- GCC flags: `-mfpu=fpv4-sp-d16` (M4), `-mfpu=fpv5-d16` (M7 DP),
  `-mfpu=fpv5-sp-d16` (M33), with `-mfloat-abi=hard` or `softfp`.
- Without `[FP64]`, C `double` is software-emulated — a frequent
  performance surprise (`1.0` literals, `printf("%f")`, libm).

## Enabling the FPU (mandatory before any FP instruction)

```c
SCB->CPACR |= (0xFu << 20);   /* CP10/CP11 full access */
__DSB(); __ISB();
```

Reset state leaves CP10/11 disabled: the first VLDR/VMOV raises a
UsageFault (NOCP). CMSIS startup usually does this in `SystemInit`.

## FP registers and FPSCR

- S0–S31 single; D0–D15 overlap pairs (D5 = S10:S11). Q0–Q7 `[MVE]`
  overlap D pairs.
- FPSCR: NZCV FP comparison flags (copied to APSR by `VMRS APSR_nzcv, FPSCR`),
  rounding mode, flush-to-zero (FZ), default NaN (DN), cumulative exception
  bits (no trapping on Cortex-M).
- Calling convention: S0–S15 caller-saved, S16–S31 callee-saved (see `08`).

## Main FP instructions (single precision; `.F64` forms `[FP64]`)

| Group | Mnemonics |
|---|---|
| Moves | VMOV (reg↔reg, core↔FP, immediate), VMRS, VMSR |
| Load/store | VLDR, VSTR, VLDM, VSTM, VPUSH, VPOP |
| Arithmetic | VADD, VSUB, VMUL, VDIV, VNEG, VABS, VSQRT |
| Multiply-accumulate | VMLA, VMLS, VNMLA, VNMLS, VFMA, VFMS (fused) |
| Compare | VCMP, VCMPE (+ VMRS to get flags) |
| Convert | VCVT (int↔float, float↔double, fixed-point), VCVTR, VRINT* (v8) |
| Select `[v8]` | VSEL<cond>, VMAXNM, VMINNM |

- VSQRT and VDIV are non-pipelined (≈14 cycles each on M4) — hoist them out
  of loops.
- Lazy stacking (FPCCR.LSPEN=1, default): exception entry reserves FP frame
  space but stores S0–S15 only if the handler uses the FPU. Keep it on.

## DSP extension `[DSP]` (M4, M7, M33+DSP, M35P, M55, M85)

Integer SIMD on 32-bit registers treated as 2×16-bit or 4×8-bit lanes.

| Group | Representative mnemonics | Notes |
|---|---|---|
| Saturating | QADD, QSUB, QDADD, QDSUB, QADD16/8, QSUB16/8 | Set Q flag (see `05`) |
| SIMD add/sub | SADD16/8, SSUB16/8, UADD16/8, USUB16/8, SASX, SSAX (+U, +Q, +SH/UH halving) | Set GE flags |
| Select | SEL | Lane select driven by GE flags |
| Packed multiply | SMULBB/BT/TB/TT, SMLABB…, SMULWB/WT, SMLAWB/WT | 16×16(+acc) |
| Dual MAC | SMUAD, SMUSD, SMLAD, SMLSD, SMLALD, SMLSLD (+X swap) | Core of FIR/FFT kernels |
| Most-significant-word | SMMUL, SMMLA, SMMLS (+R rounding) | Q31 math |
| Saturate/pack | SSAT16, USAT16, PKHBT, PKHTB | |
| Extend+add | SXTAB, SXTAH, UXTAB, UXTAH, SXTB16, UXTB16 | |
| Misc | USAD8, USADA8 | Sum of absolute differences |

- Access from C via CMSIS intrinsics (`__SMLAD`, `__QADD16`, …) or
  CMSIS-DSP library functions (`arm_fir_q15`, …). Compilers rarely
  auto-generate these.

## Helium / MVE `[MVE]` (M55, M85)

- 8 vector registers Q0–Q7, 128-bit, integer (MVE-I) and optional float
  (MVE-F: f16/f32).
- Predication (VPT blocks, tail predication), scatter-gather loads,
  low-overhead loops (WLS/DLS/LE) — designed to beat DSP-extension code by
  ~4× on filters with a single-beat-per-cycle pipeline.
- Programmed via CMSIS-DSP (MVE paths), `arm_mve.h` intrinsics, or
  auto-vectorization (`-O2 -mcpu=cortex-m55` with recent GCC/Clang).
- MVE reuses the FP register file: same CPACR enabling, same lazy-stacking
  interactions.

## Agent watchpoints

- A HardFault at the first floating-point instruction = CPACR not set
  (NOCP escalation). Check `SystemInit`/startup when FP code faults early.
- On M4 (no `[FP64]`), writing `float` math with double literals
  (`x * 2.0` instead of `2.0f`) silently pulls in soft-double — orders of
  magnitude slower. Use `-Wdouble-promotion` and `f` suffixes.
- `-mfloat-abi=hard` code in ISRs is safe thanks to lazy stacking, but
  turning LSPEN off while using FP in ISRs corrupts contexts.
- DSP intrinsics on an M3 or M23 (no `[DSP]`) fail to build or fall back to
  slow C. Gate code paths on `__ARM_FEATURE_DSP`.
- FP compare results go to FPSCR, not APSR: a `VCMP` must be followed by
  `VMRS APSR_nzcv, FPSCR` before any conditional branch.
