# 07 — Exceptions and Interrupts

For investigation of existing firmware's handlers and fault context, see
[interrupt and fault analysis](../../arm-cortex-m-reverse-engineering/references/10-interrupt-and-fault-analysis.md).
For memory-specific fault diagnosis, see
[memory fault diagnostics](../../arm-cortex-m-memory-analysis/references/11-memory-fault-diagnostics.md).

## Vector table

Array of 32-bit entries at VTOR (0x00000000 at reset on most parts):

| Offset | # | Vector | Priority |
|---|---|---|---|
| 0x00 | — | Initial MSP value | — |
| 0x04 | 1 | Reset | −3 (highest) |
| 0x08 | 2 | NMI | −2 |
| 0x0C | 3 | HardFault | −1 |
| 0x10 | 4 | MemManage `[v7+]` mainline | configurable |
| 0x14 | 5 | BusFault `[v7+]` mainline | configurable |
| 0x18 | 6 | UsageFault `[v7+]` mainline | configurable |
| 0x1C | 7 | SecureFault `[TZ]` | configurable |
| 0x2C | 11 | SVCall | configurable |
| 0x30 | 12 | DebugMonitor `[v7+]` | configurable |
| 0x38 | 14 | PendSV | configurable (set lowest for RTOS) |
| 0x3C | 15 | SysTick | configurable |
| 0x40+ | 16+ | External IRQ0…n (vendor) | configurable |

- Handler entries are **addresses with bit 0 set** (Thumb). IPSR holds the
  exception number; IRQn = IPSR − 16.
- Handlers are plain C functions (AAPCS-compatible, see `08`): no
  `__attribute__((interrupt))` needed on Cortex-M.

## Priorities

- Lower numeric value = higher priority. Implemented priority bits:
  2 on v6-M (4 levels), 3–8 on v7/v8-M (vendor choice, e.g. 4 bits on most
  STM32 = 16 levels). Unimplemented low-order bits read as zero.
- Registers: SHPR1–3 (system exceptions), NVIC_IPRn (IRQs), 8-bit fields.
- AIRCR.PRIGROUP `[v7+]` mainline splits each priority into **group
  priority** (preemption) and **subpriority** (order among pending at the
  same group priority).
- Same group priority never preempts; ties are resolved by subpriority then
  exception number.

## NVIC registers (0xE000E100 base, one bit per IRQ)

| Register | Action |
|---|---|
| ISER / ICER | Enable / disable (write 1) |
| ISPR / ICPR | Pend / unpend |
| IABR | Active state (read) |
| IPR | Priority bytes |
| STIR `[v7+]` | Software-trigger IRQ |

Use CMSIS: `NVIC_EnableIRQ`, `NVIC_SetPriority`, `NVIC_SetPriorityGrouping`.

## Exception entry and return

Entry (hardware, automatic):

1. Push 8 words on the current stack: R0–R3, R12, LR, return address, xPSR
   ("basic frame"). With FP context active `[FP]`: 26 words, adding
   S0–S15 and FPSCR ("extended frame"), or space reserved under lazy
   stacking (FPCCR.LSPEN, default on).
2. Stack realigned to 8 bytes if needed (xPSR bit 9 records the pad).
3. LR ← EXC_RETURN; PC ← vector; mode = Handler, stack = MSP.

EXC_RETURN values (v7-M, non-TrustZone):

| LR value | Return to | Stack | Frame |
|---|---|---|---|
| 0xFFFFFFF1 | Handler mode | MSP | basic |
| 0xFFFFFFF9 | Thread mode | MSP | basic |
| 0xFFFFFFFD | Thread mode | PSP | basic |
| 0xFFFFFFE1/E9/ED | as above | — | extended `[FP]` |

With TrustZone, bit 6 (S) and others further qualify the frame; always
preserve LR verbatim rather than rebuilding it.

Return: load EXC_RETURN into PC (`BX LR` or `POP {..., pc}`); hardware
unstacks and resumes. **Tail-chaining**: a pending exception at the same
or higher priority is entered without unstack/restack (6-cycle switch on
M3/M4). **Late-arriving** higher-priority exceptions hijack an in-progress
entry without extra cost.

## Masking (see `02`)

- PRIMASK: all configurable exceptions off (`__disable_irq()`).
- BASEPRI `[v7+]` mainline: threshold masking — the standard RTOS critical
  section (`basepri = MAX_SYSCALL_PRIORITY`).
- FAULTMASK `[v7+]` mainline: like PRIMASK + HardFault.
- NMI and (with PRIMASK) HardFault remain unmaskable.

## Faults

| Fault | Status | Typical causes |
|---|---|---|
| MemManage | MMFSR (CFSR[7:0]), MMFAR | MPU violation, XN execution |
| BusFault | BFSR (CFSR[15:8]), BFAR | Invalid address, peripheral error; IMPRECISERR = async store error |
| UsageFault | UFSR (CFSR[31:16]) | UNDEFINSTR, INVSTATE (bit0=0 branch), INVPC (bad EXC_RETURN), DIVBYZERO, UNALIGNED |
| HardFault | HFSR | Escalation (FORCED=1 → read CFSR), vector fetch error |
| SecureFault `[TZ]` | SFSR, SFAR | Security violations (see `10`) |

- MemManage/BusFault/UsageFault are disabled at reset; enable via
  SHCSR.{MEMFAULTENA,BUSFAULTENA,USGFAULTENA} or everything escalates to
  HardFault. ARMv6-M has **only** HardFault (and NMI).
- Fault triage recipe: read CFSR; if MMARVALID/BFARVALID read MMFAR/BFAR;
  recover stacked PC from the active stack frame (see `13`).

## SysTick

- 24-bit down counter: SYST_CSR (enable, tick int, clock source), SYST_RVR
  (reload = period − 1), SYST_CVR (write to clear), SYST_CALIB.
- `SysTick_Config(SystemCoreClock / 1000)` = 1 ms tick (CMSIS).
- With TrustZone, SysTick may be banked (secure + non-secure instances).

## RTOS pattern

- SVC for the syscall entry, PendSV (lowest priority) for context switch,
  SysTick for the time base. Pending PendSV from a high-priority ISR defers
  the switch until no other handler is active, avoiding the
  "context switch inside nested ISR" problem.

## Agent watchpoints

- Priority 0 is the **highest** configurable priority; "set to 0 to make it
  unimportant" is backwards. On a 4-bit implementation write priorities as
  `n << 4` or use CMSIS which shifts for you.
- Enabling an IRQ whose handler symbol is missing jumps to the vendor
  `Default_Handler` infinite loop — check the exact CMSIS handler name
  (e.g. `TIM2_IRQHandler`), a typo compiles silently.
- Clearing the **peripheral** interrupt flag is mandatory in the handler;
  NVIC ICPR alone does not stop a level-based interrupt from re-pending.
  Conversely a write-to-clear followed by immediate return may re-trigger
  once (buffered write) — read back the register or add `DSB`.
- An RTOS using BASEPRI (FreeRTOS `configMAX_SYSCALL_INTERRUPT_PRIORITY`)
  must not call its API from ISRs with priority above the threshold.
- `__attribute__((naked))` handlers must not contain C code other than the
  asm body; a prologue would corrupt the frame layout assumptions.
- On M0/M23-baseline there is no BASEPRI, no BusFault/UsageFault vectors:
  fault-analysis code and RTOS ports differ structurally from M3/M4.
