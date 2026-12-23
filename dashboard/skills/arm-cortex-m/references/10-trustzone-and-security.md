# 10 — TrustZone and Security (ARMv8-M) `[TZ]`

TrustZone-M partitions the system into **Secure (S)** and **Non-secure
(NS)** worlds at the memory-address level. All ARMv8-M cores (M23, M33,
M35P, M55, M85) may implement it; it is a silicon option.

## Security states

- The core is in Secure or Non-secure state depending on the **address of
  the code it executes** (unlike Cortex-A's SCR.NS bit).
- After reset the core runs Secure, from the Secure vector table.
- Each state has banked resources: MSP/PSP (MSP_S, MSP_NS, PSP_S, PSP_NS),
  VTOR, MPU, SysTick (optional), PRIMASK/BASEPRI/FAULTMASK, CONTROL,
  stack-limit registers (MSPLIM/PSPLIM).
- NVIC interrupts are individually targeted to S or NS via NVIC_ITNS.
  AIRCR.PRIS can de-prioritize all NS exceptions below S ones.

## Memory attribution: SAU + IDAU

| Unit | Who defines it | Role |
|---|---|---|
| SAU | Software (Secure, registers at 0xE000EDD0) | Up to 8 regions marked NS or NSC |
| IDAU | Silicon vendor (fixed or via vendor registers) | System-level attribution map |

- Effective attribute = the **more secure** of SAU and IDAU for each address.
- Three attributes: **S** (Secure), **NS** (Non-secure), **NSC**
  (Non-secure callable: Secure memory that may contain SG entry points).
- Typical vendor layout: address bit 28 selects the world
  (e.g. 0x08000000 NS flash alias vs 0x0C000000 S flash on STM32L5).

## Cross-world control flow

| Direction | Mechanism |
|---|---|
| NS → S call | Branch to an **NSC** address whose first instruction is `SG`; continues into Secure code ("veneer") |
| S → NS call | `BLXNS Rm` (bit 0 of Rm clear = NS target); return address protected via FNC_RETURN (0xFEFFFFFF) pushed on the Secure stack |
| S → NS branch | `BXNS` |
| Exceptions | Hardware switches world per-vector; registers are automatically stacked **and cleared** when leaving Secure for an NS handler |

- A NS branch into Secure memory without `SG` at an NSC address →
  SecureFault (INVEP).
- `TT/TTT/TTA/TTAT Rd, Rn` query the security attributes and MPU region of
  an address — used to validate NS-supplied pointers.

## CMSE (Cortex-M Security Extensions, `arm_cmse.h`, `-mcmse`)

```c
/* Secure side: entry point callable from NS */
int __attribute__((cmse_nonsecure_entry)) s_service(int arg);

/* Secure side: calling a NS callback */
typedef void __attribute__((cmse_nonsecure_call)) (*ns_cb_t)(void);
```

- The compiler generates the SG veneer (placed in the NSC section via
  linker option `--cmse-implib --out-implib=secure_gateway.o`), clears
  caller-visible registers on return, and switches calling conventions.
- Validate every NS pointer with `cmse_check_address_range(ptr, size,
  CMSE_NONSECURE | CMSE_MPU_READWRITE)` before dereferencing — otherwise
  Secure code becomes a confused deputy.
- Banked `CONTROL_NS`, `MSP_NS`… are reachable from Secure via
  `MRS Rd, MSP_NS` etc.

## SecureFault

- Vector 7, Secure-only, status in SFSR / address in SFAR (0xE000EDE4/E8):
  INVEP (bad entry), INVIS (bad integrity signature), INVER (bad
  EXC_RETURN), AUVIOL (attribution violation), INVTRAN, LSPERR, LSERR.
- On M23 (baseline) there is no SecureFault vector: violations go to
  Secure HardFault.

## Stack limits and stack sealing

- MSPLIM/PSPLIM `[v8]` (mainline; Secure-only on baseline) raise a
  UsageFault (STKOF) on stack overflow — enable them in every port.
- Seal the top of Secure stacks with the value 0xFEF5EDA5 (two words), per
  Arm's "Secure stack sealing" advisory, so a crafted EXC_RETURN cannot
  walk past the stack base.

## Typical project structure

1. Secure image: boot, SAU/IDAU setup, secure services, veneer table
   (import library given to the NS link).
2. Non-secure image: ordinary application linked against the veneer
   import library; calls secure services like normal functions.
3. Secure boot jumps to NS: set VTOR_NS, MSP_NS from the NS vector table,
   then `BLXNS` to the NS reset handler (bit 0 cleared).

## Agent watchpoints

- Forgetting `SG` placement rules: veneers must be in memory attributed
  **NSC by the SAU/IDAU**, not merely Secure. Linker section typically
  `.gnu.sgstubs`.
- Secure code must never push NS-controlled function pointers into plain
  `BLX` — use the `cmse_nonsecure_call` type so the compiler emits BLXNS
  with register clearing.
- Returning secrets in R0–R3 from a non-entry Secure function is fine, but
  a `cmse_nonsecure_entry` return leaks only R0 (rest cleared) — design
  APIs accordingly.
- Banked SysTick/MPU mean "it works in Secure" proves nothing about the NS
  configuration; configure both worlds explicitly.
- When TrustZone is not implemented by the silicon, everything runs Secure
  with no SAU: don't add `-mcmse` to such builds.
