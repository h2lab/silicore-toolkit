# 08 — Function Calling Conventions (AAPCS)

AAPCS32 ("Procedure Call Standard for the Arm Architecture", see `16`)
governs every C ↔ assembly boundary on Cortex-M.

## Core register roles

| Register | AAPCS role | Preserved across calls? |
|---|---|---|
| R0–R3 | Arguments 1–4 / return value | **No** (caller-saved) |
| R4–R8 | Local variables | **Yes** (callee-saved) |
| R9 | Platform register (usually just callee-saved v6) | Yes (platform-dependent) |
| R10, R11 | Local variables (R11 = FP with `-fno-omit-frame-pointer`) | Yes |
| R12 (IP) | Intra-procedure scratch (veneers, PLT) | No |
| R13 (SP) | Stack pointer | Yes (restored to call value) |
| R14 (LR) | Return address | No (callee may clobber once saved) |
| R15 (PC) | — | — |

## FP register roles `[FP]` (hard-float ABI, `-mfloat-abi=hard`)

| Register | Role | Preserved? |
|---|---|---|
| S0–S15 (D0–D7) | FP arguments / return | No |
| S16–S31 (D8–D15) | — | **Yes** (callee-saved) |
| FPSCR | Status/control | Not preserved (except mode bits by convention) |

With `-mfloat-abi=softfp` or `soft`, floats pass in core registers.
**Hard and soft ABIs do not link together** — all objects and libraries
must agree.

## Argument passing

- First four 32-bit arguments in R0–R3, remainder on the stack
  (pushed right-to-left, SP points to the 5th argument on entry).
- 64-bit integers/doubles (softfp): even/odd register **pair**
  (R0:R1 or R2:R3); a 32-bit argument after a 64-bit one may backfill.
- 8/16-bit arguments are widened to 32 bits.
- Structs ≤ 4 bytes in one register; larger structs split across
  registers/stack; structs > 16 bytes effectively passed by implicit copy.
- Return: 32-bit in R0, 64-bit in R0:R1; structs > 4 bytes (non-homogeneous)
  via memory pointed to by a hidden R0 argument.
- Hard-float: float/double arguments in S0–S15/D0–D7; homogeneous FP
  aggregates (≤ 4 members) in consecutive FP registers.
- Variadic functions always use the core-register (softfp-like) rules for
  the variadic part — even with `-mfloat-abi=hard`.

## Stack discipline

- Full-descending stack; SP is **8-byte aligned at every public interface**
  (function call, exception entry). Inside a leaf it may be 4-byte aligned.
- A typical prologue/epilogue keeps alignment by pushing an even number of
  registers: `PUSH {r4-r7, lr}` + a dummy register, or `PUSH {r4, lr}`.

## Writing assembly callable from C

```text
    .syntax unified
    .thumb
    .global strrev32
    .type   strrev32, %function
; uint32_t strrev32(uint32_t x);
strrev32:
    RBIT  r0, r0        ; args in r0..r3
    BX    lr            ; result in r0
    .size strrev32, . - strrev32
```

- Save/restore any of R4–R11, S16–S31 you use: `PUSH {r4-r6, lr}` …
  `POP {r4-r6, pc}`.
- Non-leaf functions must save LR before any BL.
- Do not leave data below SP (no red zone on handler-capable stacks:
  an interrupt can clobber it at any instant).

## Calling C from assembly / handlers

- R0–R3, R12, LR, xPSR are already caller-saved by hardware on exception
  entry (see `07`), which is why ordinary C functions work as handlers.
- When calling C from hand-written asm, assume R0–R3, R12, LR and FPSCR
  flags are destroyed.

## Inline assembly (GCC/Clang)

```c
static inline uint32_t rev(uint32_t x)
{
    uint32_t r;
    __asm volatile ("rbit %0, %1" : "=r"(r) : "r"(x));
    return r;
}
```

- Declare every written register in outputs or clobbers; add `"memory"`
  clobber when the asm reads/writes RAM the compiler can't see.
- `volatile` prevents removal/reordering of asm with side effects.
- Prefer CMSIS intrinsics (`__REV`, `__LDREXW`, `__set_BASEPRI`) over raw
  inline asm.

## Agent watchpoints

- Assembly that clobbers R4–R11 without saving them corrupts the caller's
  locals — the classic "works until -O2" bug.
- `PUSH {r4-r7}` (odd count × 4 = 16 OK, but `PUSH {r4-r6}` = 12 bytes)
  before calling external code breaks 8-byte alignment → subtle
  double/LDRD faults and printf misbehavior. Count the pushed registers.
- Mixing objects built with `-mfloat-abi=hard` and `softfp` links only if
  the EABI attributes happen to agree — check `readelf -A` when FP values
  arrive corrupted.
- A handler written in asm that uses the FPU must respect lazy stacking;
  easiest rule: touch FP registers only in C handlers, let hardware manage
  the frame.
- R9 may be reserved (PIC / RWPI builds, `-mpic-register`); don't allocate
  it in asm destined for relocatable firmware.
