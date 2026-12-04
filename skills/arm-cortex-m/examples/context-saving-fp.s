@ =============================================================================
@ context-saving-fp.s — full context save/restore WITH FPU registers
@ (RTOS-style context switch in PendSV, Cortex-M4F/M7/M33 with hard-float)
@
@ FPU context model (references/07 and /09):
@
@  - On exception entry, if the interrupted code had an ACTIVE FP context
@    (CONTROL.FPCA = 1), the hardware uses an EXTENDED frame: it reserves
@    space for s0-s15 + FPSCR on top of the basic frame (26 words total)
@    and clears EXC_RETURN bit 4 (0xFFFFFFED instead of 0xFFFFFFFD).
@
@  - With LAZY STACKING (FPCCR.LSPEN = 1, the reset default) the s0-s15
@    slots are only RESERVED, not written. The actual store happens
@    automatically on the FIRST FP instruction executed afterwards —
@    including our VSTMDB below. So touching FP registers here is safe
@    and triggers the deferred save exactly when needed.
@
@  - The hardware never saves s16-s31 (callee-saved): the context switcher
@    must do it, but ONLY for tasks that actually used the FPU — tested
@    via EXC_RETURN bit 4. This keeps FP-free tasks fast.
@
@ Build: arm-none-eabi-gcc -c -mcpu=cortex-m4 -mthumb \
@            -mfpu=fpv4-sp-d16 -mfloat-abi=hard context-saving-fp.s
@ =============================================================================

    .syntax unified
    .cpu    cortex-m4
    .fpu    fpv4-sp-d16             @ required for VSTMDB/VLDMIA to assemble
    .thumb

    .text

    .extern g_current_sp_slot       @ uint32_t *: current TCB's saved-SP field
    .extern next_task_sp            @ uint32_t *next_task_sp(void);

@ -----------------------------------------------------------------------------
@ PendSV_Handler — FP-aware context switch
@ -----------------------------------------------------------------------------
    .global PendSV_Handler
    .type   PendSV_Handler, %function
PendSV_Handler:
    @ --- 1. Save outgoing task ---------------------------------------------
    MRS     r0, psp                 @ task stack (handler itself runs on MSP)

    TST     lr, #0x10               @ EXC_RETURN bit 4:
                                    @   1 -> basic frame (task used no FP)
                                    @   0 -> extended frame (FP context live)
    IT      EQ
    VSTMDBEQ r0!, {s16-s31}         @ FP task only: save callee-saved FP regs.
                                    @ This VSTMDB is itself an FP instruction,
                                    @ so it also FLUSHES the lazy-stacking
                                    @ state: s0-s15/FPSCR land in the slots
                                    @ the hardware reserved on entry.

    STMDB   r0!, {r4-r11, lr}       @ integer callee-saved regs + EXC_RETURN.
                                    @ LR MUST be part of the per-task context:
                                    @ it encodes whether THIS task's frame is
                                    @ basic or extended, and the next task may
                                    @ differ.

    LDR     r1, =g_current_sp_slot
    LDR     r2, [r1]
    STR     r0, [r2]                @ TCB->sp = complete context handle

    @ --- 2. Scheduler pick --------------------------------------------------
    PUSH    {r1, lr}                @ even count: MSP stays 8-byte aligned
    BL      next_task_sp            @ r0 = incoming task's saved SP
    POP     {r1, lr}

    CLREX                           @ invalidate any interrupted LDREX/STREX

    @ --- 3. Restore incoming task ------------------------------------------
    LDMIA   r0!, {r4-r11, lr}       @ integer regs + ITS OWN EXC_RETURN

    TST     lr, #0x10               @ did the incoming task have FP context?
    IT      EQ
    VLDMIAEQ r0!, {s16-s31}         @ yes: restore its callee-saved FP regs

    MSR     psp, r0                 @ PSP -> hardware frame (basic or extended;
                                    @ the EXC_RETURN in LR tells the hardware
                                    @ which unstacking to perform)
    BX      lr
    .size   PendSV_Handler, . - PendSV_Handler

@ -----------------------------------------------------------------------------
@ Task stack layout saved by this handler (TCB->sp points at r4):
@
@   FP task (EXC_RETURN bit4 = 0):        Integer task (bit4 = 1):
@     sp+0x00  r4..r11, EXC_RETURN          sp+0x00  r4..r11, EXC_RETURN
@     sp+0x24  s16..s31          (sw)       sp+0x24  r0..r3, r12, lr,
@     sp+0x64  r0..r3, r12, lr,                       PC, xPSR       (hw)
@              PC, xPSR          (hw)
@     sp+0x84  s0..s15, FPSCR    (hw/lazy)
@     (+ 1 alignment word: the extended frame is 0x68 bytes, hardware
@      8-byte-aligns and records the pad in xPSR bit 9)
@
@ New-task fabrication: build the INTEGER layout and seed the stored
@ EXC_RETURN with 0xFFFFFFFD (Thread/PSP/basic). The task acquires an FP
@ context automatically the first time it executes an FP instruction
@ (CONTROL.FPCA set by hardware); from then on its frames are extended.
@ -----------------------------------------------------------------------------

@ -----------------------------------------------------------------------------
@ One-time FP setup required BEFORE any FP instruction (references/09):
@
@   SCB->CPACR |= 0xF << 20;          // enable CP10/CP11 (else NOCP fault)
@   __DSB(); __ISB();
@   FPU->FPCCR |= FPU_FPCCR_ASPEN_Msk // automatic state preservation
@              |  FPU_FPCCR_LSPEN_Msk;// + lazy stacking (reset defaults)
@
@ Pitfalls checked by this design:
@  - Clearing LSPEN while using this switcher wastes ~17 cycles per
@    exception on FP tasks but stays correct; clearing ASPEN breaks it.
@  - Never test CONTROL.FPCA in the handler instead of LR bit 4: entering
@    the exception already rewrote CONTROL for Handler mode.
@  - A hard-float ISR that uses the FPU needs NO special code: lazy
@    stacking covers s0-s15, and the compiler saves s16-s31 per AAPCS.
@ -----------------------------------------------------------------------------
