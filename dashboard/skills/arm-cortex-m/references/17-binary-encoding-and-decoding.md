# 17 — Binary Encoding and Decoding (reading raw Thumb from flash)

How to turn raw bytes from a flash dump / memory read into Thumb
instructions. Encodings follow DDI 0403/0553 (see `16`); when a tool is
available, `arm-none-eabi-objdump -D -bbinary -Mforce-thumb` is the
authoritative cross-check (`13`).

## Step 0 — byte order

Instruction memory is a stream of **16-bit halfwords, each little-endian**.
A 32-bit instruction is the halfword at the lower address (hw1) followed by
the next one (hw2); the two halfwords are **not** swapped with each other.

```text
flash bytes:  70 B5            → hw1 = 0xB570           (16-bit instr)
flash bytes:  00 F0 0A F8      → hw1 = 0xF000, hw2 = 0xF80A  (32-bit instr)
```

## Step 1 — 16-bit or 32-bit?

Look at hw1[15:11]:

| hw1[15:11] | hw1 range | Length |
|---|---|---|
| 0b11101 | 0xE800–0xEFFF | 32-bit |
| 0b11110 | 0xF000–0xF7FF | 32-bit |
| 0b11111 | 0xF800–0xFFFF | 32-bit |
| anything else | < 0xE800 | 16-bit |

Mnemonic rule: **hw1 < 0xE800 ⇒ 16-bit**. (0xE000–0xE7FF is the 16-bit
unconditional `B`.) On ARMv6-M the only 32-bit instructions are BL,
DMB/DSB/ISB, and MRS/MSR.

## Step 2a — 16-bit top-level opcode map (hw1[15:10])

| Bits [15:10] | hw1 hex range | Group |
|---|---|---|
| 00xxxx | 0x0000–0x3FFF | Shift imm (LSLS/LSRS/ASRS), ADDS/SUBS reg/imm3, MOVS/CMP/ADDS/SUBS imm8 |
| 010000 | 0x4000–0x43FF | Data processing reg: ANDS, EORS, LSLS, LSRS, ASRS, ADCS, SBCS, RORS, TST, RSBS, CMP, CMN, ORRS, MULS, BICS, MVNS (op = hw1[9:6]) |
| 010001 | 0x4400–0x47FF | High-register ADD/CMP/MOV; **BX Rm = 0x4700+ (Rm<<3)**, BLX Rm = 0x4780+ |
| 01001x | 0x4800–0x4FFF | LDR Rt, [PC, #imm8*4] (literal) |
| 0101xx | 0x5000–0x5FFF | Load/store register offset (STR/STRH/STRB/LDRSB/LDR/LDRH/LDRB/LDRSH) |
| 011xxx | 0x6000–0x7FFF | STR/LDR imm5*4 (0x6xxx), STRB/LDRB imm5 (0x7xxx) |
| 100xxx | 0x8000–0x9FFF | STRH/LDRH imm5*2 (0x8xxx), STR/LDR [SP, #imm8*4] (0x9xxx) |
| 10100x / 10101x | 0xA000–0xAFFF | ADR (ADD Rd, PC) / ADD Rd, SP, #imm |
| 1011xx | 0xB000–0xBFFF | Misc, see below |
| 11000x / 11001x | 0xC000–0xCFFF | STMIA / LDMIA Rn!, {reglist} |
| 1101xx | 0xD000–0xDFFF | **B<cond>** (cond = hw1[11:8], imm8), 0xDE = UDF, 0xDF = SVC |
| 11100x | 0xE000–0xE7FF | B (unconditional, imm11) |

Miscellaneous block 0xBxxx:

| Pattern | Instruction |
|---|---|
| 0xB0xx | ADD/SUB SP, #imm7*4 (bit 7 = SUB) |
| 0xB1xx/0xB3xx/0xB9xx/0xBBxx | CBZ/CBNZ `[v7+/M23]` |
| 0xB2xx | SXTH/SXTB/UXTH/UXTB |
| 0xB4xx/0xB5xx | PUSH {reglist} / PUSH {reglist, LR} |
| 0xB662/0xB672 | CPSIE i / CPSID i |
| 0xBAxx | REV/REV16/REVSH |
| 0xBCxx/0xBDxx | POP {reglist} / POP {reglist, PC} |
| 0xBExx | BKPT #imm8 |
| 0xBF00/10/20/30/40 | NOP/YIELD/WFE/WFI/SEV |
| 0xBFxy (y≠0) | IT block: x = firstcond, y = mask `[v7]` |

For the 16-bit `PUSH` encoding `1011 010M register_list`, bits [7:0] are a
mask for R0–R7, and bit [8] (`M`) adds LR. Each selected register consumes
four bytes on the full-descending stack. For example, halfword `0xB508`
selects R3 and LR, so `PUSH {R3, LR}` decreases SP by eight bytes.

Register fields in most 16-bit encodings: Rd/Rt = bits [2:0],
Rn = [5:3], Rm = [8:6]; imm8 encodings use Rd = [10:8].

## Step 2b — 32-bit groups (hw1[12:11] + hw1[10:4], hw2[15])

| hw1 pattern | Group |
|---|---|
| 0xE88x–0xE9xx | LDM/STM.W, LDRD/STRD, LDREX/STREX, TBB/TBH |
| 0xEAxx–0xEBxx | Data processing, shifted register (AND.W, ADD.W…) |
| 0xECxx–0xEFxx | Coprocessor / FP / MVE (VLDR, VADD.F32…) |
| 0xF0xx–0xF3xx with hw2[15] = 0 | Data processing, modified immediate; plain imm (MOVW/MOVT = 0xF240/0xF2C0 family, SSAT/USAT/BFI/UBFX) |
| 0xF0xx–0xF7xx with hw2[15] = 1 | **Branches & misc control** (B.W, BL, MSR/MRS, barriers) |
| 0xF8xx–0xF9xx | Load/store single (LDR.W, STRB.W, LDRSH.W…, neg/writeback forms) |
| 0xFAxx | Register-controlled shift, extend, SIMD `[DSP]` |
| 0xFBxx | Multiply, MLA, SMLAxy, UMULL, SDIV/UDIV |

Branches & misc control (hw1 = 0xF000–0xF7FF, hw2[15] = 1), key cases:

| hw2[14] hw2[12] | Instruction |
|---|---|
| 0, 0 | B<cond>.W (cond = hw1[9:6]) or MSR/MRS/barriers when cond = 111x |
| 0, 1 | B.W (unconditional, 24-bit range) |
| 1, 1 | **BL** |

Specific fixed encodings worth memorizing:

| hw1 hw2 | Instruction |
|---|---|
| F3BF 8F4F | DSB SY |
| F3BF 8F5F | DMB SY |
| F3BF 8F6F | ISB SY |
| F3EF 8xyz | MRS Rx, spec_reg |
| F38x 88yz | MSR spec_reg, Rx |

## Step 3 — decoding BL (most common 32-bit instruction)

```text
hw1 = 11110 S imm10        hw2 = 11 J1 1 J2 imm11
I1 = ~(J1 ^ S); I2 = ~(J2 ^ S)
offset = SignExtend(S:I1:I2:imm10:imm11:'0')   ; 25-bit, ±16 MB
target = address_of_BL + 4 + offset
```

Example: at 0x08000100, bytes `00 F0 0A F8` → hw1 0xF000, hw2 0xF80A.
S = 0, imm10 = 0; J1 = hw2[13] = 1, J2 = hw2[11] = 1, imm11 = 0x00A.
I1 = ~(1 ^ 0) = 0, I2 = 0 → offset = 0:0:0:0000000000:00000001010:0 = +0x14.
Target = 0x08000100 + 4 + 0x14 = **0x08000118**.
Note: because of the inversion, J1 = J2 = 1 with S = 0 encodes small
**positive** offsets — apply the formula, not intuition.

16-bit B<cond> target = PC + 4 + SignExtend(imm8:'0') (±256 B);
16-bit B target = PC + 4 + SignExtend(imm11:'0') (±2 KB).

## Modified immediate decoding (32-bit data processing, `i:imm3:imm8`)

| i:imm3[2:1] | Result for abcdefgh |
|---|---|
| 00 00 | 0x000000ab |
| 00 01 | 0x00ab00ab |
| 00 10 | 0xab00ab00 |
| 00 11 | 0xabababab |
| else | `1bcdefgh` rotated right by `i:imm3:imm8[7]` (8–31) |

## Recognizing structures in a raw dump

- **Vector table** (start of flash): word 0 = RAM address (0x20xxxxxx,
  initial MSP); following words = **odd** flash addresses (Thumb bit).
  Repeated identical odd values = default handler.
- **Function prologue**: `xx B5` (PUSH {…, LR}) or `2D E9 xx xx`
  (STMDB SP!, … = PUSH.W); epilogue `xx BD` (POP {…, PC}) or `70 47`
  (BX LR = 0x4770).
- **Literal pools**: 4-byte-aligned data (addresses, large constants) right
  after `xx BD`/`70 47`, referenced by earlier `4x` (LDR Rt, [PC]) opcodes.
  Do not decode pool words as instructions.
- **Padding**: 0x0000 (MOVS r0, r0) or 0xBF00 (NOP) runs between functions;
  0xFFFF (erased flash) decodes as garbage 32-bit prefixes — stop there.
- **IT followed by conditional-looking code**: a 0xBFxy halfword before
  instructions explains "missing" branches (`05`).

## Decoding procedure (recipe)

1. Fix the load address (flash base, e.g. 0x08000000) — needed for all
   PC-relative results.
2. Pair bytes little-endian into halfwords; classify each via Step 1.
3. Decode with the Step 2 maps; compute branch/literal targets with
   PC = instruction address + 4.
4. Mark literal pools and padding as data; re-synchronize at the next
   obvious prologue if decoding desynchronizes (a wrong 16/32 split
   corrupts everything after it).
5. Cross-check availability (`14`): e.g. a 0xEBxx opcode in an "M0 image"
   means wrong base address or data, since v6-M lacks that encoding.

## Agent watchpoints

- Byte-swapping the **entire word** (treating 4 bytes as one little-endian
  32-bit value) scrambles 32-bit instructions: swap within each halfword
  only.
- PC-relative math uses instruction address **+ 4** (two halfwords ahead),
  and LDR-literal additionally aligns: base = (addr + 4) & ~3.
- The same bytes decode differently depending on where decoding starts;
  when a dump makes no sense, slide the start by 2 bytes and retry.
- 0x4770 (`BX LR`), 0xB5xx/0xBDxx (PUSH/POP), 0xBF00 (NOP), 0xDF (SVC),
  0xBE (BKPT), 0xDE (UDF) are reliable anchors — verify a suspected code
  region by finding them at coherent places.
- Branch offsets stored in the encoding are halved (last bit implicit 0);
  forgetting the final `:'0'` shift halves every computed target.
- When exactness matters (writing patches, computing veneers), reproduce
  the result with objdump or the ARM ARM encoding diagrams (`16`) —
  this file is for fast triage, not for authoritative assembly.
