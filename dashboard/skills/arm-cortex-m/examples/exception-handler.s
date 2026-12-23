@ =============================================================================
@ exception-handler.s — exception/interrupt handler examples for ARM Cortex-M
@
@ Demonstrates: vector table layout, a minimal C-compatible handler,
@ the hardware-stacked frame, EXC_RETURN decoding, and a HardFault
@ handler that recovers the faulting context. See references/07 and /13.
@
@ Build: arm-none-eabi-gcc -c -mcpu=cortex-m4 -mthumb exception-handler.s
@ =============================================================================

    .syntax unified
    .cpu    cortex-m4
    .thumb

@ -----------------------------------------------------------------------------
@ 1. Vector table (excerpt).
@ Entry 0 is the initial MSP, not code. Handler addresses get their Thumb
@ bit automatically because the symbols are declared %function elsewhere.
@ The linker script must place and KEEP(*(.isr_vector)) at the flash base
@ (or wherever VTOR will point; alignment rules in references/06).
@ -----------------------------------------------------------------------------
    .section .isr_vector, "a", %progbits
    .word   _estack                 @ 0x00: initial Main Stack Pointer
    .word   Reset_Handler           @ 0x04: exception  1
    .word   NMI_Handler             @ 0x08: exception  2
    .word   HardFault_Handler       @ 0x0C: exception  3 (asm, below)
    .word   MemManage_Handler       @ 0x10  [v7+] mainline
    .word   BusFault_Handler        @ 0x14  [v7+] mainline
    .word   UsageFault_Handler      @ 0x18  [v7+] mainline
    .word   0, 0, 0, 0              @ 0x1C-0x28: reserved (SecureFault on [TZ])
    .word   SVC_Handler             @ 0x2C: exception 11
    .word   DebugMon_Handler        @ 0x30
    .word   0                       @ 0x34: reserved
    .word   PendSV_Handler          @ 0x38: exception 14 (context switch)
    .word   SysTick_Handler         @ 0x3C: exception 15
    .word   TIM2_IRQHandler         @ 0x40: IRQ 0 + ... (vendor-specific order!)

    @ Weak defaults: any unimplemented handler falls into Default_Handler.
    .weak   NMI_Handler
    .thumb_set NMI_Handler, Default_Handler
    .weak   MemManage_Handler
    .thumb_set MemManage_Handler, Default_Handler
    .weak   BusFault_Handler
    .thumb_set BusFault_Handler, Default_Handler
    .weak   UsageFault_Handler
    .thumb_set UsageFault_Handler, Default_Handler
    .weak   SVC_Handler
    .thumb_set SVC_Handler, Default_Handler
    .weak   DebugMon_Handler
    .thumb_set DebugMon_Handler, Default_Handler
    .weak   PendSV_Handler
    .thumb_set PendSV_Handler, Default_Handler
    .weak   TIM2_IRQHandler
    .thumb_set TIM2_IRQHandler, Default_Handler
    .extern Reset_Handler
    .extern _estack

    .text

    .global Default_Handler
    .type   Default_Handler, %function
Default_Handler:
    B       .                       @ spin: attach a debugger, read IPSR
    .size   Default_Handler, . - Default_Handler

@ -----------------------------------------------------------------------------
@ 2. Why a plain function works as a handler.
@ On exception entry the HARDWARE pushes {r0-r3, r12, lr, return-addr, xPSR}
@ (the "basic frame", 8 words) and loads LR with EXC_RETURN. So a handler
@ only needs to respect the normal AAPCS rules: save r4-r11 if used,
@ return with BX LR. No special "interrupt" attribute exists or is needed.
@
@ SysTick_Handler: increments a counter — exactly what the C compiler
@ would emit for: void SysTick_Handler(void){ g_ticks++; }
@ -----------------------------------------------------------------------------
    .global SysTick_Handler
    .type   SysTick_Handler, %function
SysTick_Handler:
    LDR     r0, =g_ticks            @ literal-pool load of the address
    LDR     r1, [r0]
    ADDS    r1, r1, #1
    STR     r1, [r0]
    BX      lr                      @ LR = EXC_RETURN -> triggers unstacking
    .size   SysTick_Handler, . - SysTick_Handler

@ -----------------------------------------------------------------------------
@ 3. Peripheral IRQ handler: clear the SOURCE, then confirm it.
@ The pending flag must be cleared in the PERIPHERAL (NVIC pend bit alone
@ is not enough for level interrupts). The read-back/DSB prevents the
@ "IRQ fires twice" artifact caused by the buffered store completing
@ after exception return (references/07 watchpoints).
@ -----------------------------------------------------------------------------
    .equ    TIM2_SR,   0x40000010   @ example addresses: VENDOR-SPECIFIC
    .equ    UIF_MASK,  0x00000001

    .type   TIM2_IRQHandler_impl, %function
TIM2_IRQHandler_impl:
    LDR     r0, =TIM2_SR
    LDR     r1, [r0]
    BICS    r1, r1, #UIF_MASK       @ rc_w0 flag: write 0 to clear
    STR     r1, [r0]
    DSB                             @ force the write out before returning
    @ ... actual work, or just set a flag and let the main loop run ...
    BX      lr
    .size   TIM2_IRQHandler_impl, . - TIM2_IRQHandler_impl

@ -----------------------------------------------------------------------------
@ 4. HardFault handler with context recovery (naked-style, pure asm).
@ EXC_RETURN bit 2 tells WHICH stack holds the frame:
@   bit2 = 0 -> MSP (fault in a handler, or thread on MSP)
@   bit2 = 1 -> PSP (thread code on the process stack)
@ We pass the frame pointer + EXC_RETURN to a C function:
@   void hardfault_c(uint32_t *frame, uint32_t exc_return);
@ frame[0..7] = r0, r1, r2, r3, r12, lr, PC(faulting), xPSR
@ then C reads SCB->CFSR / BFAR / MMFAR for the cause (references/13).
@ -----------------------------------------------------------------------------
    .extern hardfault_c
    .global HardFault_Handler
    .type   HardFault_Handler, %function
HardFault_Handler:
    TST     lr, #4                  @ test EXC_RETURN bit 2
    ITE     EQ                      @ [v7] IT block; v6-M variant below
    MRSEQ   r0, msp                 @ frame is on the main stack
    MRSNE   r0, psp                 @ frame is on the process stack
    MOV     r1, lr                  @ pass EXC_RETURN for full decoding
    B       hardfault_c             @ tail call; never returns
    .size   HardFault_Handler, . - HardFault_Handler

@ v6-M (M0/M0+) variant — no IT, no TST with high immediates in 16-bit:
@ HardFault_Handler:
@     MOVS  r0, #4
@     MOV   r1, lr
@     TST   r1, r0
@     BEQ   1f
@     MRS   r0, psp
@     B     hardfault_c
@ 1:  MRS   r0, msp
@     B     hardfault_c

@ -----------------------------------------------------------------------------
@ 5. SVC handler: extracting the immediate of the "SVC #n" instruction.
@ The stacked PC (frame[6]) points AFTER the SVC; the imm8 lives in the
@ low byte of the 16-bit instruction at PC-2. Standard syscall dispatch.
@ -----------------------------------------------------------------------------
    .extern svc_dispatch            @ void svc_dispatch(uint32_t n, uint32_t *frame);
    .global SVC_Handler_impl
    .type   SVC_Handler_impl, %function
SVC_Handler_impl:
    TST     lr, #4
    ITE     EQ
    MRSEQ   r1, msp
    MRSNE   r1, psp
    LDR     r0, [r1, #24]           @ frame[6] = stacked return PC
    LDRB    r0, [r0, #-2]           @ imm8 of the SVC instruction [v7+]
    B       svc_dispatch
    .size   SVC_Handler_impl, . - SVC_Handler_impl

    .bss
    .align  2
g_ticks:
    .space  4

@ =============================================================================
@ EXC_RETURN quick reference (non-TrustZone, see references/07 for [TZ]):
@   0xFFFFFFF1  return to Handler mode, frame on MSP, basic frame
@   0xFFFFFFF9  return to Thread  mode, frame on MSP, basic frame
@   0xFFFFFFFD  return to Thread  mode, frame on PSP, basic frame
@   0xFFFFFFE1/E9/ED  same, with FP (extended) frame — see
@                     context-saving-fp.s; bit 4 = 0 means FP frame.
@ Never build these by hand: preserve the LR received at entry.
@ =============================================================================
