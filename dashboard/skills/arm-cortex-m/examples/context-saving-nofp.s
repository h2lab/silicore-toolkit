@ =============================================================================
@ context-saving-nofp.s — full context save/restore WITHOUT FPU
@ (RTOS-style context switch in PendSV)
@
@ Principle (references/07): on exception entry the HARDWARE already pushed
@ the caller-saved half of the context onto the task's stack (PSP):
@
@         (high addr)  xPSR
@                      PC          <- return address of the task
@                      LR
@                      r12
@                      r3, r2, r1, r0
@         (low addr)                 <- PSP after entry
@
@ The handler therefore only needs to save the CALLEE-saved registers
@ r4-r11 to complete the context. PendSV is configured at the LOWEST
@ priority so a switch only ever happens when no other ISR is active.
@
@ Build: arm-none-eabi-gcc -c -mcpu=cortex-m3 -mthumb context-saving-nofp.s
@ =============================================================================

    .syntax unified
    .cpu    cortex-m3               @ v7-M version (M0 variant at the bottom)
    .thumb

    .text

@ Scheduler interface (C side):
@   uint32_t *g_current_sp_slot;  points to current TCB's saved-SP field
@   uint32_t *next_task_sp(void); picks next task, returns its saved SP
    .extern g_current_sp_slot
    .extern next_task_sp

@ -----------------------------------------------------------------------------
@ PendSV_Handler — ARMv7-M (Cortex-M3/M4 without FPU, or soft-float ABI)
@ -----------------------------------------------------------------------------
    .global PendSV_Handler
    .type   PendSV_Handler, %function
PendSV_Handler:
    @ --- 1. Save the outgoing task's remaining context ---------------------
    MRS     r0, psp                 @ r0 = task stack pointer (NOT MSP: the
                                    @ handler itself runs on MSP)
    STMDB   r0!, {r4-r11}           @ push callee-saved regs on the TASK stack
                                    @ (decrement-before + writeback: r0 ends
                                    @ at the new top of the task stack)

    LDR     r1, =g_current_sp_slot
    LDR     r2, [r1]
    STR     r0, [r2]                @ TCB->sp = r0  (full context now frozen)

    @ --- 2. Pick the next task --------------------------------------------
    PUSH    {r1, lr}                @ we are about to BL: save EXC_RETURN!
                                    @ (even count keeps MSP 8-byte aligned)
    BL      next_task_sp            @ r0 = new task's saved SP
    POP     {r1, lr}

    CLREX                           @ kill any dangling LDREX monitor so a
                                    @ preempted STREX in the old task fails

    @ --- 3. Restore the incoming task's context ----------------------------
    LDMIA   r0!, {r4-r11}           @ pop callee-saved regs from ITS stack
    MSR     psp, r0                 @ PSP = frame the hardware will unstack
    @ ISB not required here: exception return serializes by itself.

    @ --- 4. Return: hardware unstacks r0-r3, r12, lr, PC, xPSR -------------
    BX      lr                      @ LR = EXC_RETURN (0xFFFFFFFD: Thread,
                                    @ PSP, basic frame) — preserved, not
                                    @ rebuilt by hand
    .size   PendSV_Handler, . - PendSV_Handler

@ -----------------------------------------------------------------------------
@ Task stack layout after our STMDB (what TCB->sp points to):
@
@   sp+0x00  r4      <- saved by software (this handler)
@   sp+0x04  r5
@   ...
@   sp+0x1C  r11
@   sp+0x20  r0      <- saved by hardware on exception entry
@   ...
@   sp+0x38  PC
@   sp+0x3C  xPSR    (bit 24 = T bit, MUST be 1 in fabricated frames)
@
@ A NEW task is created by fabricating exactly this 16-word frame with:
@ xPSR = 0x01000000, PC = task entry (bit 0 clear in the stacked value:
@ the hardware sets Thumb state from xPSR.T), LR = task-exit trap,
@ r4-r11/r0-r3 = don't-care or the task argument in r0.
@ -----------------------------------------------------------------------------

@ -----------------------------------------------------------------------------
@ ARMv6-M variant (Cortex-M0/M0+): STMDB/LDMIA of high registers do not
@ exist — only STMIA/LDMIA on r0-r7. Strategy: move the stack pointer
@ DOWN first, store low regs, then copy high regs through low ones.
@ -----------------------------------------------------------------------------
    .global PendSV_Handler_v6m
    .type   PendSV_Handler_v6m, %function
PendSV_Handler_v6m:
    MRS     r0, psp
    SUBS    r0, r0, #32             @ reserve 8 words manually
    STMIA   r0!, {r4-r7}            @ save low callee-saved (r0 advances 16)
    MOV     r4, r8                  @ copy high regs into free low regs...
    MOV     r5, r9
    MOV     r6, r10
    MOV     r7, r11
    STMIA   r0!, {r4-r7}            @ ...and store them (r0 back at top+32)
    SUBS    r0, r0, #32             @ r0 = new top of task stack

    LDR     r1, =g_current_sp_slot
    LDR     r2, [r1]
    STR     r0, [r2]

    PUSH    {r1, lr}
    BL      next_task_sp
    POP     {r1, r2}
    MOV     lr, r2                  @ v6-M POP cannot target LR directly

    ADDS    r0, r0, #16             @ restore HIGH regs first (they sit above)
    LDMIA   r0!, {r4-r7}
    MOV     r8, r4
    MOV     r9, r5
    MOV     r10, r6
    MOV     r11, r7
    MSR     psp, r0                 @ PSP = hardware-frame address (top+32)
    SUBS    r0, r0, #32
    LDMIA   r0!, {r4-r7}            @ then the low regs
    BX      lr
    .size   PendSV_Handler_v6m, . - PendSV_Handler_v6m

@ =============================================================================
@ Triggering a context switch from anywhere (C or asm):
@     SCB->ICSR = SCB_ICSR_PENDSVSET_Msk;   // 0xE000ED04 bit 28
@     __DSB(); __ISB();
@ The switch runs when the core returns below PendSV's priority — never in
@ the middle of another ISR (tail-chaining handles the ordering for free).
@
@ What does NOT need saving here, and why:
@   r0-r3, r12, LR, PC, xPSR  -> stacked by hardware on entry/exit
@   PSP                       -> stored in the TCB (it IS the context handle)
@   PRIMASK/BASEPRI           -> save them too if tasks may hold critical
@                                sections across a block (RTOS design choice)
@   FPU registers             -> absent here; see context-saving-fp.s
@ =============================================================================
