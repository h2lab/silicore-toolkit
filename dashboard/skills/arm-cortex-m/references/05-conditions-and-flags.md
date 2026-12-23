# 05 — Conditions and Flags

## APSR condition flags

| Flag | Meaning | Set by |
|---|---|---|
| N | Negative (bit 31 of result) | Flag-setting data processing |
| Z | Zero | idem |
| C | Carry / NOT borrow / last shifted-out bit | Arithmetic, shifts, compares |
| V | Signed overflow | Arithmetic |
| Q `[DSP]` | Sticky saturation | QADD/SSAT/SMLA…; cleared only by MSR |
| GE[3:0] `[DSP]` | Per-lane SIMD results | SADD8/SSUB16…; consumed by SEL |

Subtraction carry convention (ARM): `SUBS`/`CMP` set **C = 1 when no borrow**
(i.e. Rn ≥ operand unsigned). This is the opposite of x86.

## Flag-setting rules

- 32-bit (Thumb-2) encodings set flags only with the `S` suffix:
  `ADDS.W`, `SUBS.W`, `ANDS`, …
- 16-bit encodings on ARMv6-M (and outside IT on v7+) **always set flags**;
  unified syntax therefore requires the `S` spelling (`MOVS`, `ADDS`, `LSLS`).
- `CMP`, `CMN`, `TST`, `TEQ` only set flags, no destination.
- Shifts set C to the last bit shifted out (immediate shift of 0 leaves
  C unchanged for LSL).

## Condition codes

| Code | Flags tested | Meaning (after CMP) |
|---|---|---|
| EQ / NE | Z=1 / Z=0 | equal / not equal |
| CS (HS) / CC (LO) | C=1 / C=0 | unsigned ≥ / unsigned < |
| MI / PL | N=1 / N=0 | negative / positive-or-zero |
| VS / VC | V=1 / V=0 | overflow / no overflow |
| HI / LS | C=1 ∧ Z=0 / inverse | unsigned > / unsigned ≤ |
| GE / LT | N=V / N≠V | signed ≥ / signed < |
| GT / LE | Z=0 ∧ N=V / inverse | signed > / signed ≤ |
| AL | always | default, usually omitted |

- Use CS/CC/HI/LS for unsigned comparisons, GE/LT/GT/LE for signed —
  mixing them is a classic logic bug.

## Conditional execution per profile

| Mechanism | v6-M / M23 baseline | v7-M / v8-M mainline |
|---|---|---|
| B<cond> | yes (±254 B) | yes (±1 MB with 32-bit encoding) |
| IT blocks | **no** | yes |
| CBZ/CBNZ | M23 yes, v6-M **no** | yes |

## IT blocks `[v7]` mainline

```text
    CMP   r0, #0
    ITTE  NE            ; Then, Then, Else on condition NE
    MOVNE r1, #1        ; executed if NE
    ADDNE r2, r2, #1    ; executed if NE
    MOVEQ r1, #0        ; executed if EQ
```

Rules:

- `IT` + up to 4 condition suffixes: each extra letter is `T` (same
  condition) or `E` (inverse). First suffix is always implied `T`.
- Every instruction inside the block **must** carry the matching condition
  suffix; unified syntax enforces it.
- 16-bit instructions inside an IT block do **not** set flags unless
  spelled with `S`.
- Branches (B, BL, BX…) are allowed only as the **last** instruction of
  the block.
- Do not branch into the middle of an IT block; do not modify PC except as
  the last instruction. Exceptions can occur mid-block (state kept in
  EPSR.IT).
- GNU as in unified syntax auto-generates IT instructions for conditional
  mnemonics when targeting v7-M, but writing them explicitly is clearer
  and required by Clang's integrated assembler.

## Typical idioms

```text
; abs(r0), v7-M
    CMP  r0, #0
    IT   LT
    RSBLT r0, r0, #0

; abs(r0), v6-M (no IT)
    ASRS r1, r0, #31
    EORS r0, r0, r1
    SUBS r0, r0, r1

; clamp upper bound: r0 = min(r0, r1), v7-M
    CMP  r0, r1
    IT   HI
    MOVHI r0, r1
```

## Agent watchpoints

- Writing `MOV r0, #1` for M0 fails or silently becomes `MOVS`: on v6-M the
  encoding sets flags, so unified syntax requires `MOVS`. If flags must be
  preserved, restructure the code.
- `SUBS` + `BCS` means "branch if **no** borrow" (unsigned ≥). Review any
  carry-based loop bound logic carefully.
- An IT block in code targeted at M0/M23 baseline is an assembly error
  (`-mcpu=cortex-m0`); replace with a conditional branch.
- `ADDS/SUBS` immediately before a conditional branch that tests a
  **different** comparison: check nothing clobbers the flags in between
  (including MOVS inserted by the assembler).
- The Q flag is sticky: test with `MRS`, clear with
  `MSR APSR_nzcvq, ...`; saturation does not raise any exception.
