@ =============================================================================
@ function-call.s — AAPCS calling-convention examples for ARM Cortex-M
@
@ Demonstrates: leaf vs non-leaf functions, callee-saved registers,
@ 8-byte stack alignment, stack arguments, 64-bit argument pairs,
@ calling C from assembly, tail calls. See references/08 (AAPCS) and /11.
@
@ Build: arm-none-eabi-gcc -c -mcpu=cortex-m4 -mthumb function-call.s
@ =============================================================================

    .syntax unified
    .cpu    cortex-m4
    .thumb

    .text

@ -----------------------------------------------------------------------------
@ 1. Leaf function (calls nothing).
@ uint32_t leaf_sum3(uint32_t a, uint32_t b, uint32_t c);
@ Only uses r0-r3 (caller-saved) -> no stack frame at all, LR untouched.
@ -----------------------------------------------------------------------------
    .global leaf_sum3
    .type   leaf_sum3, %function    @ %function sets the Thumb bit on the
leaf_sum3:                          @ symbol — omitting it HardFaults callers
    ADDS    r0, r0, r1
    ADDS    r0, r0, r2
    BX      lr                      @ leaf return: LR still holds the caller
    .size   leaf_sum3, . - leaf_sum3

@ -----------------------------------------------------------------------------
@ 2. Non-leaf function using callee-saved registers.
@ uint32_t checksum(const uint8_t *buf, uint32_t len);
@ Rules applied:
@   - r4-r5 used across the call -> MUST be saved/restored;
@   - LR saved because we make a call (BL overwrites LR);
@   - PUSH count is EVEN (4 registers = 16 bytes) so SP stays 8-byte
@     aligned at the BL (public interface), per AAPCS.
@ -----------------------------------------------------------------------------
    .extern process_byte            @ uint32_t process_byte(uint32_t acc, uint32_t b);
    .global checksum
    .type   checksum, %function
checksum:
    PUSH    {r4, r5, r6, lr}        @ even count: alignment preserved
    MOV     r4, r0                  @ r4 = buf   (survives BL)
    MOV     r5, r1                  @ r5 = len
    MOVS    r0, #0                  @ acc = 0
1:  CBZ     r5, 2f                  @ [v7+] loop exit when len == 0
    LDRB    r1, [r4], #1            @ post-indexed: *buf++  [v7+]
    BL      process_byte            @ C call: r0 = acc, r1 = byte -> r0
    SUBS    r5, r5, #1              @ count DOWN: SUBS+BNE, no extra CMP
    B       1b
2:  POP     {r4, r5, r6, pc}        @ restore + return in one instruction
    .size   checksum, . - checksum

@ v6-M variant of the loop head (no CBZ, no post-index):
@ 1:  CMP  r5, #0
@     BEQ  2f
@     LDRB r1, [r4]
@     ADDS r4, r4, #1

@ -----------------------------------------------------------------------------
@ 3. Reading stack arguments (5th argument and beyond).
@ uint32_t sum6(uint32_t a, b, c, d, e, f);
@ a..d arrive in r0-r3; e and f are on the caller's stack.
@ On entry SP points at e. If we push N registers first, the
@ offsets shift by 4*N — the #1 source of stack-argument bugs.
@ -----------------------------------------------------------------------------
    .global sum6
    .type   sum6, %function
sum6:
    PUSH    {r4, lr}                @ 8 bytes pushed -> args move to SP+8
    ADDS    r0, r0, r1
    ADDS    r0, r0, r2
    ADDS    r0, r0, r3
    LDR     r4, [sp, #8]            @ e  (was [sp, #0] before the PUSH)
    ADDS    r0, r0, r4
    LDR     r4, [sp, #12]           @ f
    ADDS    r0, r0, r4
    POP     {r4, pc}
    .size   sum6, . - sum6

@ -----------------------------------------------------------------------------
@ 4. 64-bit arguments: even/odd register PAIRS.
@ uint64_t scale64(uint32_t k, uint64_t v);
@ k -> r0; v CANNOT use r1:r2 (pair must start even) -> v = r3:r2,
@ and r1 is left unused. Result in r1:r0.
@ -----------------------------------------------------------------------------
    .global scale64
    .type   scale64, %function
scale64:
    UMULL   r12, r1, r0, r2         @ r1:r12 = k * v.lo  (r12 is scratch)
    MLA     r1, r0, r3, r1          @ hi += k * v.hi (truncated 64-bit result)
    MOV     r0, r12
    BX      lr
    .size   scale64, . - scale64

@ -----------------------------------------------------------------------------
@ 5. Allocating locals on the stack.
@ void fill_and_use(void);  — 24-byte local buffer passed to a C function.
@ Keep the TOTAL frame (pushes + SUB) a multiple of 8.
@ Never store below SP: an interrupt may clobber it at any time (no red zone).
@ -----------------------------------------------------------------------------
    .extern consume                 @ void consume(uint8_t *buf, uint32_t len);
    .global fill_and_use
    .type   fill_and_use, %function
fill_and_use:
    PUSH    {r4, lr}                @ 8 bytes
    SUB     sp, sp, #24             @ locals: 8+24 = 32, multiple of 8: OK
    MOV     r0, sp                  @ buf = sp (lowest address of the buffer)
    MOVS    r1, #24
    BL      consume
    ADD     sp, sp, #24             @ release locals BEFORE the POP
    POP     {r4, pc}
    .size   fill_and_use, . - fill_and_use

@ -----------------------------------------------------------------------------
@ 6. Tail call: jump, don't call.
@ uint32_t wrapper(uint32_t x);  -> returns helper(x + 1)
@ B (not BL) reuses our own LR: helper returns directly to OUR caller.
@ Only legal when no callee-saved state remains to restore.
@ -----------------------------------------------------------------------------
    .extern helper
    .global wrapper
    .type   wrapper, %function
wrapper:
    ADDS    r0, r0, #1
    B       helper                  @ tail call (B.W reaches +-16 MB on v7+)
    .size   wrapper, . - wrapper

@ -----------------------------------------------------------------------------
@ 7. Calling through a function pointer.
@ uint32_t apply(uint32_t (*fn)(uint32_t), uint32_t arg);
@ BLX requires bit 0 SET in the register (Thumb bit); function symbols
@ loaded with LDR =sym or passed from C already have it.
@ -----------------------------------------------------------------------------
    .global apply
    .type   apply, %function
apply:
    PUSH    {r4, lr}
    MOV     r4, r0                  @ keep the pointer (r0 becomes the arg)
    MOV     r0, r1
    BLX     r4                      @ bit 0 clear here would raise INVSTATE
    POP     {r4, pc}
    .size   apply, . - apply

@ =============================================================================
@ AAPCS cheat sheet (full rules in references/08):
@   r0-r3   arguments / return value — caller-saved, clobber freely
@   r4-r11  callee-saved — save before use, restore before return
@   r12     scratch (intra-procedure) — caller-saved
@   r13 SP  8-byte aligned at every call boundary, full-descending
@   r14 LR  return address — save it if and only if you BL
@   Returns: 32-bit in r0, 64-bit in r1:r0; FP (hard ABI) in s0/d0
@   With FPU hard ABI: s0-s15 caller-saved, s16-s31 callee-saved
@ =============================================================================
