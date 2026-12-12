# 11 — Memory fault diagnostics

## Objective

Translate a Cortex-M fault into a memory-level diagnosis: which access,
to which address, violated what, and why the address was formed.

This reference covers the memory interpretation of faults. Exception
architecture, frame layout and EXC_RETURN semantics live in
`arm-cortex-m` `07-exceptions-and-interrupts.md`; generic fault
workflow in `arm-cortex-m-reverse-engineering`
`10-interrupt-and-fault-analysis.md`.

## Toolkit entry point

Run `fault_info` on the stopped target first: it executes the registered
architecture fault-analysis service and renders a diagnostic report.
Use manual register decoding to deepen or cross-check its output, not to
replace it.

## Evidence collection (before anything else)

Do not reset. Capture:

- Core registers, including MSP, PSP, CONTROL, IPSR and EXC_RETURN (LR
  in handler context).
- SCB fault state: CFSR (0xE000ED28), HFSR, MMFAR, BFAR, AFSR; SHCSR for
  enable/active state. On v8-M, also SFSR/SFAR for Secure faults.
- The exception frame from the correct stack (selected by EXC_RETURN),
  if its integrity is plausible.
- The faulting instruction's disassembly at the stacked PC.

Valid-flag discipline: MMFAR is meaningful only with MMARVALID set,
BFAR only with BFARVALID. Without the valid bit, the register content
is stale — never report it as the fault address.

## Memory-relevant status decoding

| Fault | Status bits | Memory interpretation |
|---|---|---|
| MemManage | DACCVIOL / IACCVIOL + MMFAR | MPU data/instruction permission violation — compare MMFAR against the decoded MPU policy (`08-memory-protection.md`) |
| MemManage | MSTKERR / MUNSTKERR | Stacking/unstacking crossed an MPU boundary — stack placement vs MPU regions, often stack overflow into a guard |
| BusFault | PRECISERR + BFAR | Bus error at BFAR: unmapped address, powered-down domain, disabled clock, external bus error |
| BusFault | IMPRECISERR | Buffered store failed *earlier*; stacked PC does **not** point at the culprit — identify candidate stores upstream |
| BusFault | IBUSERR | Instruction fetch failed: PC in unmapped/XN space — usually a corrupted return address or function pointer |
| BusFault | STKERR / UNSTKERR | Stacking touched invalid memory — SP outside RAM, classic stack overflow signature |
| UsageFault | UNALIGNED | Unaligned access (multi-word always; single if UNALIGN_TRP) — usually a miscast or corrupted pointer |
| UsageFault | STKOF (v8-M) | SP crossed MSPLIM/PSPLIM — hardware-confirmed stack overflow |
| UsageFault | INVPC / INVSTATE | Corrupted EXC_RETURN or Thumb bit — often secondary to stack/frame corruption |
| HardFault | FORCED (HFSR) | Escalated configurable fault — decode CFSR for the original cause |
| HardFault | VECTTBL (HFSR) | Vector fetch failed — VTOR or table memory invalid (`07-memory-initialization.md`) |
| SecureFault (v8-M) | SFSR + SFAR | Security attribution violation — compare against SAU/IDAU map (`08-memory-protection.md`) |

v6-M (M0/M0+) has no fault status registers or configurable fault
handlers: everything is a HardFault with no CFSR/MMFAR/BFAR. Diagnosis
relies entirely on the stacked frame and instruction analysis.

## From fault address to root cause

1. Classify the fault address against the validated memory map: which
   region, or no region at all.
2. Decode the faulting instruction's addressing: base register + offset.
   Reconstruct the base register value from the frame/registers.
3. Interpret the base value's provenance: null (address ≈ small struct
   offset), stale stack address, freed heap chunk, uninitialized
   pattern, bit-flipped valid pointer (single-bit distance from a
   plausible address is measurable — compute it).
4. Check whether the *frame itself* is trustworthy: SP in range,
   stacked xPSR plausible, stacked PC in executable memory. A fault
   secondary to stack corruption has an untrustworthy frame; say so
   instead of over-interpreting it (`10-memory-corruption.md`).

## Escalation and nesting pitfalls

- A fault inside a fault handler escalates to HardFault (or lockup from
  HardFault/NMI): the visible fault may hide the original one. Check
  SHCSR active bits and both stacks for earlier frames.
- Disabled MemManage/BusFault/UsageFault (SHCSR) means everything
  surfaces as HardFault; the CFSR still latches the precise cause.
- CFSR bits are write-one-to-clear and *accumulate*: multiple set bits
  may describe multiple historical faults, not one event. Correlate with
  the frame before combining them into a single narrative.

## Next steps

Load `10-memory-corruption.md` to pursue the writer of a corrupted
pointer, or `05-stack-analysis.md` for overflow-signature faults.
