@ =============================================================================
@ bit-manipulation.s — detailed bit-manipulation routines for ARM Cortex-M
@
@ Target: ARMv7-M (Cortex-M3/M4/M7) unless noted; v6-M fallbacks included.
@ Availability of each instruction: references/14.
@
@ Build: arm-none-eabi-gcc -c -mcpu=cortex-m4 -mthumb bit-manipulation.s
@ =============================================================================

    .syntax unified
    .cpu    cortex-m4
    .thumb

    .text

@ -----------------------------------------------------------------------------
@ uint32_t bit_set  (uint32_t word, uint32_t n);   word |  (1<<n)
@ uint32_t bit_clear(uint32_t word, uint32_t n);   word & ~(1<<n)
@ uint32_t bit_tgl  (uint32_t word, uint32_t n);   word ^  (1<<n)
@ Build the mask with MOVS+LSLS; BIC clears without inverting first.
@ -----------------------------------------------------------------------------
    .global bit_set
    .type   bit_set, %function
bit_set:
    MOVS    r2, #1
    LSLS    r2, r2, r1          @ mask = 1 << n (register shift, [v6] OK)
    ORRS    r0, r0, r2
    BX      lr
    .size   bit_set, . - bit_set

    .global bit_clear
    .type   bit_clear, %function
bit_clear:
    MOVS    r2, #1
    LSLS    r2, r2, r1
    BICS    r0, r0, r2          @ AND NOT — no need to MVN the mask
    BX      lr
    .size   bit_clear, . - bit_clear

    .global bit_tgl
    .type   bit_tgl, %function
bit_tgl:
    MOVS    r2, #1
    LSLS    r2, r2, r1
    EORS    r0, r0, r2
    BX      lr
    .size   bit_tgl, . - bit_tgl

@ -----------------------------------------------------------------------------
@ uint32_t field_extract(uint32_t word);
@ uint32_t field_insert (uint32_t word, uint32_t val);
@ Bit-field ops, e.g. field = bits [11:4] (8 bits at position 4). [v7+]
@ UBFX/BFI replace the classic shift-and-mask pair in ONE instruction.
@ -----------------------------------------------------------------------------
    .global field_extract
    .type   field_extract, %function
field_extract:
    UBFX    r0, r0, #4, #8      @ Rd = (Rn >> lsb) & ((1<<width)-1)
    BX      lr
    .size   field_extract, . - field_extract

    .global field_insert
    .type   field_insert, %function
field_insert:
    BFI     r0, r1, #4, #8      @ word[11:4] = val[7:0]; other bits untouched
    BX      lr
    .size   field_insert, . - field_insert

@ v6-M fallback for extract (shift left then right to isolate + align):
    .global field_extract_v6m
    .type   field_extract_v6m, %function
field_extract_v6m:
    LSLS    r0, r0, #20         @ 32-11-1 = 20: drop bits above the field
    LSRS    r0, r0, #24         @ 20+4 = 24: align field to bit 0
    BX      lr
    .size   field_extract_v6m, . - field_extract_v6m

@ -----------------------------------------------------------------------------
@ uint32_t popcount(uint32_t x);
@ Parallel bit count (no POPCNT instruction on Cortex-M).
@ Classic SWAR algorithm; constants built with Thumb-2 modified immediates
@ (0x55555555, 0x33333333, 0x0F0F0F0F are all "replicated byte" encodable,
@ references/03) and one small multiply.
@ -----------------------------------------------------------------------------
    .global popcount
    .type   popcount, %function
popcount:
    MOV     r1, #0x55555555
    AND     r1, r1, r0, LSR #1
    SUB     r0, r0, r1          @ 2-bit sums
    MOV     r1, #0x33333333
    AND     r2, r1, r0, LSR #2
    AND     r0, r0, r1
    ADD     r0, r0, r2          @ 4-bit sums
    ADD     r0, r0, r0, LSR #4
    MOV     r1, #0x0F0F0F0F
    AND     r0, r0, r1          @ byte sums
    MOV     r1, #0x01010101
    MUL     r0, r0, r1          @ accumulate all bytes into the top byte
    LSRS    r0, r0, #24
    BX      lr
    .size   popcount, . - popcount

@ -----------------------------------------------------------------------------
@ uint32_t log2_floor(uint32_t x);   (x != 0)
@ CLZ-based: floor(log2(x)) = 31 - clz(x). [v7+] (no CLZ on v6-M/M23).
@ -----------------------------------------------------------------------------
    .global log2_floor
    .type   log2_floor, %function
log2_floor:
    CLZ     r0, r0
    RSB     r0, r0, #31         @ reverse subtract: r0 = 31 - r0
    BX      lr
    .size   log2_floor, . - log2_floor

@ -----------------------------------------------------------------------------
@ uint32_t next_pow2(uint32_t x);
@ Round up to the next power of two (x in 1..2^31): 1 << (32 - clz(x-1)).
@ -----------------------------------------------------------------------------
    .global next_pow2
    .type   next_pow2, %function
next_pow2:
    SUBS    r0, r0, #1          @ handles exact powers of two
    CLZ     r0, r0
    RSB     r0, r0, #32
    MOVS    r1, #1
    LSLS    r0, r1, r0          @ note: LSL by 32 yields 0 (shift amount is
    BX      lr                  @ taken modulo 256, >31 -> result 0); x=1 edge
    .size   next_pow2, . - next_pow2

@ -----------------------------------------------------------------------------
@ uint32_t bitrev(uint32_t x);        full 32-bit bit reversal   [v7+]
@ uint32_t bswap (uint32_t x);        byte swap (endianness)     [v6]
@ uint16_t bswap16(uint16_t x);       halfword byte swap         [v6]
@ Single-cycle instructions; never write loops for these.
@ -----------------------------------------------------------------------------
    .global bitrev
    .type   bitrev, %function
bitrev:
    RBIT    r0, r0              @ bit 0 <-> bit 31, etc.
    BX      lr
    .size   bitrev, . - bitrev

    .global bswap
    .type   bswap, %function
bswap:
    REV     r0, r0              @ 0xAABBCCDD -> 0xDDCCBBAA
    BX      lr
    .size   bswap, . - bswap

    .global bswap16
    .type   bswap16, %function
bswap16:
    REV16   r0, r0              @ swaps bytes inside EACH halfword
    UXTH    r0, r0              @ keep the low halfword zero-extended
    BX      lr
    .size   bswap16, . - bswap16

@ -----------------------------------------------------------------------------
@ uint32_t parity(uint32_t x);  — 1 if odd number of set bits
@ Fold halves with EOR until one bit remains. Works on all profiles
@ (spelled with S suffixes so it also assembles for v6-M).
@ -----------------------------------------------------------------------------
    .global parity
    .type   parity, %function
parity:
    LSRS    r1, r0, #16
    EORS    r0, r0, r1
    LSRS    r1, r0, #8
    EORS    r0, r0, r1
    LSRS    r1, r0, #4
    EORS    r0, r0, r1
    LSRS    r1, r0, #2
    EORS    r0, r0, r1
    LSRS    r1, r0, #1
    EORS    r0, r0, r1
    MOVS    r1, #1
    ANDS    r0, r0, r1
    BX      lr
    .size   parity, . - parity

@ -----------------------------------------------------------------------------
@ uint32_t count_trailing_zeros(uint32_t x);   (x != 0)
@ No CTZ instruction: reverse then count leading zeros.
@ -----------------------------------------------------------------------------
    .global count_trailing_zeros
    .type   count_trailing_zeros, %function
count_trailing_zeros:
    RBIT    r0, r0              @ [v7+]
    CLZ     r0, r0
    BX      lr
    .size   count_trailing_zeros, . - count_trailing_zeros

@ -----------------------------------------------------------------------------
@ Atomic bit set in RAM shared with ISRs: LDREX/STREX retry loop. [v7+]
@ void atomic_bit_set(uint32_t *addr, uint32_t n);
@ The loop retries if an exception (or another STREX) broke the monitor.
@ Keep exclusive sections SHORT; no other stores inside (references/06).
@ -----------------------------------------------------------------------------
    .global atomic_bit_set
    .type   atomic_bit_set, %function
atomic_bit_set:
    MOVS    r3, #1
    LSLS    r3, r3, r1          @ mask (computed outside the exclusive pair)
1:  LDREX   r2, [r0]            @ load + mark exclusive monitor
    ORRS    r2, r2, r3
    STREX   r1, r2, [r0]        @ r1 = 0 on success, 1 if monitor was lost
    CMP     r1, #0
    BNE     1b                  @ lost exclusivity -> retry
    BX      lr
    .size   atomic_bit_set, . - atomic_bit_set

@ v6-M fallback: no exclusives — mask interrupts around the read-modify-write
@ (CPSID i / CPSIE i), see references/02 and /07.
