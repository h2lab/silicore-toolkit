# 14 — Instruction Availability Matrix

Columns: **v6-M** = M0/M0+/M1 · **M23** = ARMv8-M baseline ·
**v7-M** = M3 · **v7E-M** = M4/M7 (DSP ext.) · **v8-M main** = M33/M35P
(DSP optional) · **M55/M85** = ARMv8.1-M mainline.
✓ = available, opt = silicon/configuration option, — = absent.

## Core integer instructions

| Instruction(s) | v6-M | M23 | v7-M | v7E-M | v8-M main | M55/M85 |
|---|---|---|---|---|---|---|
| ADD/SUB/MOV/CMP/AND/ORR/EOR/BIC/MVN/LSL/LSR/ASR/ROR (16-bit forms) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 32-bit data-processing encodings (ADD.W, modified immediates, ORN, TEQ, RRX) | — | — | ✓ | ✓ | ✓ | ✓ |
| MOVW / MOVT | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| MUL (32×32→32) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| MLA, MLS | — | — | ✓ | ✓ | ✓ | ✓ |
| UMULL/SMULL/UMLAL/SMLAL | — | — | ✓ | ✓ | ✓ | ✓ |
| SDIV, UDIV | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| CLZ | — | — | ✓ | ✓ | ✓ | ✓ |
| RBIT | — | — | ✓ | ✓ | ✓ | ✓ |
| REV/REV16/REVSH | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| SXTB/SXTH/UXTB/UXTH | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| BFC/BFI/UBFX/SBFX | — | — | ✓ | ✓ | ✓ | ✓ |
| SSAT/USAT | — | — | ✓ | ✓ | ✓ | ✓ |

## Load/store

| Instruction(s) | v6-M | M23 | v7-M | v7E-M | v8-M main | M55/M85 |
|---|---|---|---|---|---|---|
| LDR/STR(B/H), LDRSB/LDRSH | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Negative offsets, pre/post-index, writeback | — | — | ✓ | ✓ | ✓ | ✓ |
| LDRD/STRD | — | — | ✓ | ✓ | ✓ | ✓ |
| LDM/STM (r0–r7), PUSH/POP | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| LDMDB/STMDB, full register lists | — | — | ✓ | ✓ | ✓ | ✓ |
| LDREX/STREX/CLREX (+B/H) | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| LDA/STL, LDAEX/STLEX (acquire/release) | — | ✓ | — | — | ✓ | ✓ |
| LDRT/STRT (unprivileged) | — | — | ✓ | ✓ | ✓ | ✓ |

## Control flow and system

| Instruction(s) | v6-M | M23 | v7-M | v7E-M | v8-M main | M55/M85 |
|---|---|---|---|---|---|---|
| B, B<cond>, BL, BX, BLX (register) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| CBZ/CBNZ | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| IT blocks | — | — | ✓ | ✓ | ✓ | ✓ |
| TBB/TBH | — | — | ✓ | ✓ | ✓ | ✓ |
| SVC, BKPT, NOP, WFI, WFE, SEV, UDF | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| DMB/DSB/ISB | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| CPSID/CPSIE i (PRIMASK) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| CPSID/CPSIE f, FAULTMASK, BASEPRI | — | — | ✓ | ✓ | ✓ | ✓ |
| MSPLIM/PSPLIM (stack limit) | — | opt (S only) | — | — | ✓ | ✓ |
| SG, BXNS, BLXNS, TT{T,A,AT} | — | opt `[TZ]` | — | — | opt `[TZ]` | opt `[TZ]` |
| WLS/DLS/LE (low-overhead loops) | — | — | — | — | — | ✓ |

## DSP extension `[DSP]`

| Instruction(s) | v6-M | M23 | v7-M | v7E-M | v8-M main | M55/M85 |
|---|---|---|---|---|---|---|
| QADD/QSUB/QDADD/QDSUB | — | — | — | ✓ | opt | ✓ |
| SADD8/16, UADD8/16, SSUB…, SEL, GE flags | — | — | — | ✓ | opt | ✓ |
| SMULBB/BT/TB/TT, SMLAxy, SMULWx | — | — | — | ✓ | opt | ✓ |
| SMUAD/SMUSD/SMLAD/SMLSD/SMLALD/SMLSLD | — | — | — | ✓ | opt | ✓ |
| SMMUL/SMMLA/SMMLS | — | — | — | ✓ | opt | ✓ |
| SSAT16/USAT16, PKHBT/PKHTB, SXTB16, USAD8 | — | — | — | ✓ | opt | ✓ |

## Floating point and vectors

| Instruction(s) | v6-M | M23 | v7-M | M4 | M7 | v8-M main | M55/M85 |
|---|---|---|---|---|---|---|---|
| VADD.F32, VMUL.F32, VLDR, VCMP… (SP) | — | — | — | opt `[FP]` | opt `[FP]` | opt `[FP]` | opt `[FP]` |
| .F64 forms `[FP64]` | — | — | — | — | opt | — | opt |
| VFMA/VFMS (fused) | — | — | — | ✓* | ✓* | ✓* | ✓* |
| VSEL, VMAXNM/VMINNM, VRINT* | — | — | — | — | — | ✓* | ✓* |
| MVE-I / MVE-F (Q registers) `[MVE]` | — | — | — | — | — | — | opt |

\* when the FPU option is fitted.

## Compiler feature-test macros

| Macro | Meaning |
|---|---|
| `__ARM_ARCH` + `__ARM_ARCH_ISA_THUMB` | 6/7/8 + 1 (v6-M-class) or 2 (Thumb-2) |
| `__ARM_FEATURE_DSP` | `[DSP]` available |
| `__ARM_FP` | bitmask: 0x4 = SP, 0x8 = DP hardware FP |
| `__ARM_FEATURE_MVE` | bit 0 = MVE-I, bit 1 = MVE-F |
| `__ARM_FEATURE_CMSE` | 1 = v8-M security, 3 = compiling with `-mcmse` |

## Agent watchpoints

- M23 sits between v6-M and v7-M: it **adds** SDIV/UDIV, MOVW/MOVT,
  CBZ/CBNZ, exclusives — but still has **no IT blocks, no LDRD, no
  negative offsets, no CLZ**. Treat it as "v6-M plus", not "v7-M minus".
- "DSP on M33" is a licensing/configuration option: check the specific
  silicon (e.g. STM32U5 = DSP+FP fitted) before using `[DSP]` intrinsics.
- M0/M0+ multiply may be a 32-cycle iterative option (vendor choice);
  don't assume single-cycle MUL on v6-M.
- When unsure of the exact core, generate for ARMv6-M — the common subset
  runs everywhere.
