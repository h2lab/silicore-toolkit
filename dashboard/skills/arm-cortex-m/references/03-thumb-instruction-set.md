# 03 — Thumb / Thumb-2 Instruction Set

All Cortex-M cores execute Thumb state only. ARMv6-M and ARMv8-M baseline
(M23) use mostly 16-bit encodings; ARMv7-M and ARMv8-M mainline mix 16-bit
and 32-bit (Thumb-2) encodings freely. `.W` forces the 32-bit encoding,
`.N` the 16-bit one (GNU unified syntax). Availability tags per SKILL.md;
confirm in `14-instruction-availability.md`.

## Data processing — arithmetic

| Mnemonic | Availability | Operation |
|---|---|---|
| ADD, ADDS, ADC, ADCS | `[v6]` | Add / add with carry |
| SUB, SUBS, SBC, SBCS | `[v6]` | Subtract / with carry (borrow = NOT carry) |
| RSB, RSBS | `[v6]` (only `RSBS Rd, Rn, #0` on v6-M) | Reverse subtract; general form `[v7+]` |
| CMP, CMN | `[v6]` | Compare (SUBS/ADDS discarding result) |
| MUL, MULS | `[v6]` | 32×32→32 multiply |
| MLA, MLS | `[v7+]` | Multiply accumulate / subtract |
| UMULL, SMULL, UMLAL, SMLAL | `[v7+]` | 32×32→64 multiply (accumulate) |
| SDIV, UDIV | `[v7+]` (and M23) | Hardware divide; divide-by-zero → 0 or UsageFault (DIV_0_TRP) |

## Data processing — logical, moves, shifts

| Mnemonic | Availability | Operation |
|---|---|---|
| AND, ORR, EOR, BIC, ORN | ORN `[v7+]`, others `[v6]` | Bitwise ops |
| MVN | `[v6]` | Bitwise NOT |
| MOV, MOVS | `[v6]` | Move register/immediate (8-bit imm on v6-M) |
| MOVW | `[v7+]` (and M23) | Move 16-bit immediate, zero-extended |
| MOVT | `[v7+]` (and M23) | Move 16-bit immediate into top half |
| LSL, LSR, ASR, ROR | `[v6]` | Shifts/rotate (register or immediate) |
| RRX | `[v7+]` | Rotate right through carry |
| TST, TEQ | TEQ `[v7+]` | Flag-setting AND / EOR |

Thumb-2 "modified immediate": 32-bit data-processing encodings accept an
8-bit value rotated/replicated (e.g. 0x00AB00AB, 0xAB00AB00, 0xABABABAB).
Other constants require MOVW/MOVT or a literal load (see `04`).

## Bit manipulation

| Mnemonic | Availability | Operation |
|---|---|---|
| BFC, BFI | `[v7+]` | Bit-field clear / insert |
| UBFX, SBFX | `[v7+]` | Unsigned/signed bit-field extract |
| CLZ | `[v7+]` | Count leading zeros |
| RBIT | `[v7+]` | Reverse bit order |
| REV, REV16, REVSH | `[v6]` | Byte-reverse word / halfwords / signed halfword |
| SXTB, SXTH, UXTB, UXTH | `[v6]` | Sign/zero extend (v7+ adds rotation operand) |

## Load/store (addressing detail in `04`)

| Mnemonic | Availability | Operation |
|---|---|---|
| LDR, STR | `[v6]` | Word |
| LDRB, STRB, LDRH, STRH | `[v6]` | Byte / halfword, zero-extended loads |
| LDRSB, LDRSH | `[v6]` (register offset only on v6-M) | Sign-extended loads |
| LDRD, STRD | `[v7+]` | Two registers, 64-bit-ish (two 32-bit accesses) |
| LDM, STM, LDMIA, STMIA | `[v6]` | Multiple registers, increment after |
| LDMDB, STMDB | `[v7+]` | Decrement before |
| PUSH, POP | `[v6]` | STMDB/LDMIA on SP; POP may include PC |
| LDREX, STREX, CLREX | `[v7+]` | Exclusive access (spin-locks, atomics) |
| LDREXB/H, STREXB/H | `[v7+]` | Byte/halfword exclusives |
| LDRT, STRT, etc. | `[v7+]` | Unprivileged-access loads/stores |

## Branches and control flow

| Mnemonic | Availability | Operation |
|---|---|---|
| B | `[v6]` | Branch (±2 KB cond / ±16 MB uncond with `.W` on v7+) |
| B<cond> | `[v6]` | Conditional branch (±254 B 16-bit; ±1 MB 32-bit `[v7+]`) |
| BL | `[v6]` | Branch with link, ±16 MB |
| BX Rm | `[v6]` | Branch to register (bit 0 = 1 required) |
| BLX Rm | `[v6]` | Branch with link to register (no immediate BLX in Thumb-only) |
| CBZ, CBNZ | `[v7+]` and M23 | Compare and branch on (non-)zero, forward only, 0–126 B |
| IT | `[v7]` mainline only | If-Then block, up to 4 conditional instructions (see `05`) |
| TBB, TBH | `[v7+]` mainline | Table branch byte/halfword (switch statements) |

## System and hint instructions

| Mnemonic | Availability | Operation |
|---|---|---|
| SVC #imm | `[v6]` | Supervisor call → SVCall exception |
| CPSID i / CPSIE i | `[v6]` | Set/clear PRIMASK |
| CPSID f / CPSIE f | `[v7+]` mainline | Set/clear FAULTMASK |
| MRS, MSR | `[v6]` | Special register access (see `02`) |
| BKPT #imm | `[v6]` | Breakpoint (halts under debug, else HardFault/escalation) |
| NOP, WFI, WFE, SEV, YIELD | `[v6]` | Hints; WFI/WFE for low power |
| DMB, DSB, ISB | `[v6]` | Barriers (see `06`) |
| UDF #imm | `[v6]` | Permanently undefined → UsageFault/HardFault |

## Saturating and DSP (see `09` for the full SIMD list)

| Mnemonic | Availability | Operation |
|---|---|---|
| SSAT, USAT | `[v7+]` mainline | Saturate to signed/unsigned bit-width |
| QADD, QSUB, QDADD, QDSUB | `[DSP]` | Saturating arithmetic, set Q flag |
| SADD8/16, UADD8/16, etc. | `[DSP]` | SIMD byte/halfword arithmetic |
| SMLAD, SMLALD, SMULBB, … | `[DSP]` | Packed 16-bit multiply-accumulate |

## ARMv8-M additions

| Mnemonic | Availability | Operation |
|---|---|---|
| SG | `[TZ]` | Secure gateway (first instruction of NSC entry) |
| BXNS, BLXNS | `[TZ]` | Branch to non-secure state |
| TT, TTT, TTA, TTAT | `[TZ]` | Test target security attributes |
| LDA, STL, LDAEX, STLEX | `[v8]` mainline | Load-acquire / store-release |
| WLS, DLS, LE | `[v8.1]` M55/M85 | Low-overhead loops |
| VLDR/VADD/… (Q regs) | `[MVE]` | Helium vector instructions (see `09`) |

## Agent watchpoints

- On ARMv6-M, 16-bit data-processing instructions **always set flags**
  (write `ADDS`, `SUBS`, `MOVS`, `LSLS` in unified syntax); plain `ADD`
  exists only for SP/high-register forms. `adds` vs `add` assembler errors
  are the #1 porting issue.
- `SDIV/UDIV` do not exist on ARMv6-M (M0/M0+): division becomes an
  `__aeabi_uidiv` library call (dozens of cycles).
- Immediate `BLX label` does not exist in Thumb; use `BL` (interworking is
  implicit, everything is Thumb).
- `LDREX/STREX` loops must not contain stores to other addresses and should
  be short; `CLREX` belongs in context-switch code.
- IT blocks are forbidden on ARMv6-M and ARMv8-M baseline (M23); use short
  branches instead.
