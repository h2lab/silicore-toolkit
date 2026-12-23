@ =============================================================================
@ arithmetic.s — detailed arithmetic routine examples for ARM Cortex-M
@
@ Target: ARMv7-M (Cortex-M3/M4). Variants for ARMv6-M (Cortex-M0/M0+)
@ are shown where encodings differ; see references/14 for availability.
@ Conventions: AAPCS (references/08) — args in r0-r3, result in r0(/r1),
@ r4-r11 callee-saved.
@
@ Build: arm-none-eabi-gcc -c -mcpu=cortex-m4 -mthumb arithmetic.s
@ =============================================================================

    .syntax unified             @ mandatory: unified syntax (references/11)
    .cpu    cortex-m4
    .thumb

    .text

@ -----------------------------------------------------------------------------
@ uint64_t add64(uint64_t a, uint64_t b);
@ 64-bit addition using the carry flag.
@ AAPCS: a = r1:r0 (hi:lo), b = r3:r2, result = r1:r0.
@ -----------------------------------------------------------------------------
    .global add64
    .type   add64, %function
add64:
    ADDS    r0, r0, r2          @ low words;  ADDS sets C on unsigned overflow
    ADC     r1, r1, r3          @ high words + carry (ADC does not need S here)
    BX      lr
    .size   add64, . - add64

@ ARMv6-M note: identical, but spell the second instruction ADCS (16-bit
@ encodings always set flags on v6-M): ADCS r1, r1, r3.

@ -----------------------------------------------------------------------------
@ int64_t mul32x32_64(int32_t a, int32_t b);
@ Full 32x32 -> 64-bit signed multiply. [v7+] only (SMULL).
@ -----------------------------------------------------------------------------
    .global mul32x32_64
    .type   mul32x32_64, %function
mul32x32_64:
    SMULL   r0, r1, r0, r1      @ r1:r0 = r0 * r1 (RdLo, RdHi, Rn, Rm)
    BX      lr
    .size   mul32x32_64, . - mul32x32_64

@ ARMv6-M note: no SMULL. Either call the AEABI helper (__aeabi_lmul after
@ sign-extension) or decompose into 16-bit partial products with MULS.

@ -----------------------------------------------------------------------------
@ uint32_t udiv_rem(uint32_t num, uint32_t den, uint32_t *rem);
@ Hardware divide + remainder reconstruction (no hardware modulo).
@ [v7+] and M23; UsageFault on /0 only if CCR.DIV_0_TRP is set, else q = 0.
@ -----------------------------------------------------------------------------
    .global udiv_rem
    .type   udiv_rem, %function
udiv_rem:
    UDIV    r3, r0, r1          @ q = num / den
    MLS     r1, r3, r1, r0      @ rem = num - q*den (multiply-subtract)
    STR     r1, [r2]            @ *rem
    MOV     r0, r3              @ return quotient
    BX      lr
    .size   udiv_rem, . - udiv_rem

@ ARMv6-M note: no UDIV/MLS -> the compiler calls __aeabi_uidivmod, which
@ returns quotient in r0 and remainder in r1. Do the same from asm.

@ -----------------------------------------------------------------------------
@ int32_t abs32(int32_t x);
@ Branchless absolute value, two idioms.
@ -----------------------------------------------------------------------------
    .global abs32
    .type   abs32, %function
abs32:                          @ v7-M idiom: conditional RSB via IT block
    CMP     r0, #0
    IT      LT                  @ next instruction executes only if LT
    RSBLT   r0, r0, #0          @ x = 0 - x when negative
    BX      lr
    .size   abs32, . - abs32

    .global abs32_v6m
    .type   abs32_v6m, %function
abs32_v6m:                      @ v6-M idiom (no IT): sign-mask trick
    ASRS    r1, r0, #31         @ r1 = 0x00000000 (x>=0) or 0xFFFFFFFF (x<0)
    EORS    r0, r0, r1          @ conditional one's complement
    SUBS    r0, r0, r1          @ +1 when negative -> two's complement
    BX      lr
    .size   abs32_v6m, . - abs32_v6m

@ -----------------------------------------------------------------------------
@ uint32_t umin(uint32_t a, uint32_t b);
@ Unsigned minimum. Note the UNSIGNED condition codes (HI/LS, not GT/LE):
@ mixing signed and unsigned conditions is a classic bug (references/05).
@ -----------------------------------------------------------------------------
    .global umin
    .type   umin, %function
umin:
    CMP     r0, r1              @ sets C = (a >= b) unsigned (C = no borrow)
    IT      HI                  @ HI: C=1 and Z=0 -> a > b
    MOVHI   r0, r1
    BX      lr
    .size   umin, . - umin

@ -----------------------------------------------------------------------------
@ int32_t sat_add(int32_t a, int32_t b);
@ Saturating addition.
@ With the DSP extension (M4/M7/M33+DSP): one instruction, sets Q flag.
@ -----------------------------------------------------------------------------
    .global sat_add
    .type   sat_add, %function
sat_add:
    QADD    r0, r0, r1          @ [DSP] saturates to 0x80000000/0x7FFFFFFF
    BX      lr
    .size   sat_add, . - sat_add

    .global sat_add_generic     @ portable v7-M version without [DSP]
    .type   sat_add_generic, %function
sat_add_generic:
    ADDS    r2, r0, r1          @ ADDS sets V on signed overflow
    BVC     1f                  @ no overflow: result is r2
    @ Overflow: saturate toward the sign of the true result.
    @ If a >= 0 (and overflow) -> +INT_MAX; if a < 0 -> INT_MIN.
    MVN     r2, r0, ASR #31     @ r2 = ~(a>>31) = 0x7FFFFFFF or 0x80000000
1:  MOV     r0, r2
    BX      lr
    .size   sat_add_generic, . - sat_add_generic

@ -----------------------------------------------------------------------------
@ uint32_t avg_floor(uint32_t a, uint32_t b);
@ Overflow-free unsigned average: (a & b) + ((a ^ b) >> 1).
@ Demonstrates Thumb-2 flexible second operand (shift folded into ADD).
@ -----------------------------------------------------------------------------
    .global avg_floor
    .type   avg_floor, %function
avg_floor:
    AND     r2, r0, r1
    EOR     r0, r0, r1
    ADD     r0, r2, r0, LSR #1  @ [v7+] barrel shifter on operand 2, free
    BX      lr
    .size   avg_floor, . - avg_floor

@ -----------------------------------------------------------------------------
@ uint32_t mac16x16(uint32_t packed_a, uint32_t packed_b, uint32_t acc);
@ [DSP] dual 16-bit multiply-accumulate in one cycle:
@ acc += a.lo*b.lo + a.hi*b.hi  — the core of FIR/dot-product kernels.
@ -----------------------------------------------------------------------------
    .global mac16x16
    .type   mac16x16, %function
mac16x16:
    SMLAD   r0, r0, r1, r2      @ Rd = Rn.b*Rm.b + Rn.t*Rm.t + Ra, Q on ovfl
    BX      lr
    .size   mac16x16, . - mac16x16

@ -----------------------------------------------------------------------------
@ uint32_t mul10(uint32_t x);
@ Strength reduction: constant multiply without MUL.
@ x*10 = (x + x*4) * 2 — one ADD with shifted operand + one LSL.
@ -----------------------------------------------------------------------------
    .global mul10
    .type   mul10, %function
mul10:
    ADD     r0, r0, r0, LSL #2  @ x*5
    LSLS    r0, r0, #1          @ *2 (flags are irrelevant here)
    BX      lr
    .size   mul10, . - mul10
