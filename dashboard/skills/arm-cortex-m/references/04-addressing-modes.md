# 04 — Addressing Modes

All memory access goes through load/store instructions; there are no
memory-operand ALU instructions. Base register + offset forms below.

## Immediate offset

```text
LDR  Rt, [Rn, #imm]      ; address = Rn + imm
STRB Rt, [Rn, #imm]
```

| Encoding | Availability | Offset range |
|---|---|---|
| 16-bit LDR/STR word | `[v6]` | 0–124, multiple of 4 |
| 16-bit LDRH/STRH | `[v6]` | 0–62, multiple of 2 |
| 16-bit LDRB/STRB | `[v6]` | 0–31 |
| 16-bit LDR/STR [SP, #imm] | `[v6]` | 0–1020, multiple of 4 |
| 32-bit LDR/STR, positive | `[v7+]` | 0–4095, any alignment of offset |
| 32-bit LDR/STR, negative/writeback | `[v7+]` | −255…+255 |
| LDRD/STRD | `[v7+]` | ±1020, multiple of 4 |

- ARMv6-M has **no negative immediate offsets**: `LDR r0, [r1, #-4]` does not
  assemble; pre-decrement the base instead.

## Register offset

```text
LDR Rt, [Rn, Rm]             ; [v6] no shift
LDR Rt, [Rn, Rm, LSL #2]     ; [v7+] shift 0–3
```

- Typical for array indexing: `LDR r0, [r1, r2, LSL #2]` = `r1[r2]` on a
  word array (one instruction on v7+, two on v6-M).

## Pre-indexed and post-indexed `[v7+]`

```text
LDR Rt, [Rn, #imm]!    ; pre-indexed:  Rn += imm, then access [Rn]
LDR Rt, [Rn], #imm     ; post-indexed: access [Rn], then Rn += imm
```

- Not available on ARMv6-M or ARMv8-M baseline. Compilers use them heavily
  for pointer-walking loops on M3/M4/M7/M33.

## PC-relative (literal) loads

```text
LDR Rt, [PC, #imm]     ; literal pool access
LDR Rt, =0x12345678    ; GNU pseudo-instruction, assembler places the literal
ADR Rt, label          ; address of nearby label (PC + offset, no load)
```

- The effective base is `Align(PC, 4)` where PC = instruction address + 4.
- Range: 0–1020 bytes (16-bit encoding), ±4095 (`[v7+]` 32-bit).
- `LDR =` emits the constant into a literal pool; control pool placement
  with `.ltorg` after unconditional branches (see `11`).
- On v7+, prefer `MOVW/MOVT` for constants when avoiding data loads
  (flash wait states, position independence).

## Multiple registers

```text
LDMIA Rn!, {r0-r3, r5}    ; load multiple, increment after, writeback
STMDB Rn!, {r4-r11}       ; store multiple, decrement before   [v7+]
PUSH {r4-r7, lr}          ; = STMDB SP!, {...}
POP  {r4-r7, pc}          ; = LDMIA SP!, {...}; PC pop = return
```

- Register list is always processed lowest register ↔ lowest address.
- ARMv6-M: LDM/STM registers r0–r7 only; PUSH may add LR, POP may add PC.
- `[v7+]`: full register lists; LDM including both writeback base and that
  register in the list is UNPREDICTABLE.
- LDM/STM/PUSH/POP require 4-byte-aligned addresses — **never unaligned**,
  even on v7-M.

## Alignment summary

| Access | v6-M | v7-M / v8-M mainline |
|---|---|---|
| LDRB/STRB | any | any |
| LDRH/STRH | 2-byte | unaligned OK (unless UNALIGN_TRP set) |
| LDR/STR | 4-byte | unaligned OK (slower, may be split) |
| LDRD/LDM/STM/PUSH/POP/exclusives | 4-byte | 4-byte, always |
| Device/Strongly-ordered memory | aligned | aligned, always |

## Agent watchpoints

- `LDR r0, [r1, #-8]` or writeback forms in code meant for M0/M23 baseline:
  assembly error. Restructure with explicit SUBS/ADDS.
- A literal pool out of range ("invalid literal constant: pool needs to be
  closer") means a missing `.ltorg` in a long function.
- `POP {pc}` with a stacked value whose bit 0 is clear → INVSTATE fault.
  Saved LR from `PUSH {lr}` is fine; hand-crafted return addresses must set
  bit 0.
- Unaligned LDM/STM traps even on v7-M; only single loads/stores tolerate
  unaligned addresses there.
- ADR targets must be in the same section and close (±4095 max); for far or
  cross-section addresses use `LDR =label` or MOVW/MOVT.
