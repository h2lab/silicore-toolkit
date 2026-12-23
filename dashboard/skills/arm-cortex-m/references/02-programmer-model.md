# 02 — Programmer Model

## Core registers

| Register | Role | Notes |
|---|---|---|
| R0–R3 | General purpose, "low" | Argument/result registers (AAPCS, see `08`) |
| R4–R7 | General purpose, "low" | Reachable by most 16-bit encodings |
| R8–R12 | General purpose, "high" | Limited 16-bit access on ARMv6-M (MOV/ADD/CMP/BX only) |
| R13 (SP) | Stack pointer | Banked: MSP or PSP, selected by CONTROL.SPSEL; bits [1:0] always 0 |
| R14 (LR) | Link register | Return address on BL/BLX; EXC_RETURN code in handlers |
| R15 (PC) | Program counter | Reads as current instruction address + 4; bit 0 must be 1 on any branch target (Thumb state) |

- Cortex-M executes **Thumb state only**. Writing an address with bit 0 clear
  to PC (via BX/BLX/POP/exception return) raises a fault (INVSTATE).
- There are no banked R8–R12 "FIQ" registers as on A/R profiles.

## Stack pointers

- **MSP** (Main Stack Pointer): used after reset and in Handler mode, always.
- **PSP** (Process Stack Pointer): optional, Thread mode only; typical for
  RTOS task stacks.
- Initial MSP is loaded from vector table offset 0x0 at reset.
- Both stacks are full-descending. Hardware forces 8-byte alignment on
  exception entry (STKALIGN, see `07`).
- Access the non-current SP with `MRS Rd, MSP/PSP` and `MSR MSP/PSP, Rn`
  (privileged only for MSR).

## Program status registers (xPSR)

Composite xPSR = APSR | IPSR | EPSR; read/write via MRS/MSR.

| Field | Bits | Register | Meaning |
|---|---|---|---|
| N, Z, C, V | 31–28 | APSR | Condition flags (see `05`) |
| Q | 27 | APSR `[DSP]` | Saturation sticky flag (QADD, SSAT, SMLA…) |
| GE[3:0] | 19–16 | APSR `[DSP]` | SIMD greater-or-equal flags (SEL) |
| ICI/IT | 26–25, 15–10 | EPSR | IT block state / interrupted LDM-STM state |
| T | 24 | EPSR | Thumb bit, must be 1; 0 causes INVSTATE UsageFault |
| Exception number | 8–0 | IPSR | 0 = Thread mode; 1–15 system exceptions; 16+ = IRQ n + 16 |

- EPSR is not directly readable by MRS (reads as zero); it is stacked/unstacked
  on exceptions.

## Special registers (MRS/MSR, privileged for MSR except APSR)

| Register | Availability | Effect |
|---|---|---|
| PRIMASK | `[v6]` all | 1 bit; set = masks all configurable-priority exceptions (`CPSID i` / `CPSIE i`) |
| FAULTMASK | `[v7+]` mainline | Masks everything except NMI (`CPSID f`); cleared automatically on exception return |
| BASEPRI | `[v7+]` mainline | Masks exceptions at priority ≥ BASEPRI (0 = disabled); basis for RTOS critical sections |
| CONTROL | all | See below |

CONTROL bits:

| Bit | Name | Meaning |
|---|---|---|
| 0 | nPRIV | Thread mode: 0 = privileged, 1 = unprivileged |
| 1 | SPSEL | Thread mode: 0 = MSP, 1 = PSP (always MSP in Handler mode) |
| 2 | FPCA `[FP]` | FP context active (managed by hardware) |
| 3 | SFPA `[TZ]` | Secure FP active |

- After writing CONTROL, insert an `ISB` to guarantee the new stack/privilege
  is visible to subsequent instructions.

## Modes and privilege

| Mode | Entered by | Privilege | SP |
|---|---|---|---|
| Thread | Reset, exception return | Privileged or unprivileged (CONTROL.nPRIV) | MSP or PSP |
| Handler | Exception entry | Always privileged | Always MSP |

- Unprivileged code cannot: use MSR/MRS on masked registers (except APSR),
  execute CPS, access the PPB (NVIC/SCB/SysTick) unless the implementation
  allows it, or access MPU-protected privileged regions.
- The only way back from unprivileged Thread to privileged is via an
  exception (typically `SVC`).
- ARMv6-M: unprivileged Thread mode is an optional implementation feature;
  M0 cores often run everything privileged.

## Exception return (summary, details in `07`)

In Handler mode LR holds EXC_RETURN (0xFFFFFFxx). Loading it into PC
(`BX LR`, `POP {PC}`) triggers exception return, selecting the return stack
and mode from its low bits.

## Agent watchpoints

- `MOV R8, R9`-style high-register data processing is **not** encodable on
  ARMv6-M except MOV/ADD/CMP; arithmetic on high registers needs a low
  register detour.
- `MSR CONTROL` without a following `ISB` is a classic RTOS context-switch bug.
- Reading xPSR with `MRS Rd, XPSR` returns IPSR+APSR; the IT/ICI bits read
  as zero — do not try to inspect IT state in software.
- BASEPRI does not exist on M0/M0+/M23 (baseline); portable critical sections
  must fall back to PRIMASK.
- Writes to APSR flags via MSR are unprivileged-legal; everything else
  requires privilege and silently does nothing (no fault) on ARMv6-M when
  unprivileged — check generated code when porting.
