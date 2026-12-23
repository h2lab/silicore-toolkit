# 16 — Authoritative References

Binary encodings and architectural statements in this skill are indicative;
these documents are the ground truth. All are published by Arm Ltd. on
developer.arm.com unless noted.

## Architecture Reference Manuals (the normative ISA/behavior source)

| Document | Arm ID | Covers |
|---|---|---|
| ARMv6-M Architecture Reference Manual | DDI 0419 | M0, M0+, M1 |
| ARMv7-M Architecture Reference Manual | DDI 0403 | M3, M4, M7 |
| ARMv8-M Architecture Reference Manual | DDI 0553 | M23, M33, M35P, M55, M85 (incl. v8.1-M, MVE) |

## Technical Reference Manuals (per-core implementation)

| Core | Arm ID |
|---|---|
| Cortex-M0 | DDI 0432 |
| Cortex-M0+ | DDI 0484 |
| Cortex-M3 | DDI 0337 |
| Cortex-M4 | DDI 0439 (FPU: part of TRM) |
| Cortex-M7 | DDI 0489 |
| Cortex-M23 | DDI 0550 |
| Cortex-M33 | 100230 |
| Cortex-M55 | 101051 |
| Cortex-M85 | 101924 |

TRMs state what is implementation-defined for the core (pipeline, cycle
counts, option lists); the silicon vendor's reference manual states the
chip-level integration (memory map, IRQ table, clocks, flash timings).

## ABI and tooling standards

| Document | ID | Content |
|---|---|---|
| AAPCS32 — Procedure Call Standard for the Arm Architecture | IHI 0042 (now `abi-aa/aapcs32` on GitHub) | Calling convention (`08`) |
| Arm C Language Extensions (ACLE) | IHI 0053 / `acle` on GitHub | Intrinsics, feature macros (`14`) |
| ARM-THUMB Interworking / ELF for Arm (AAELF32) | IHI 0044 | Relocation, Thumb bit, EABI attributes |
| Run-time ABI (RTABI, `__aeabi_*` helpers) | IHI 0043 | Division/FP helper functions |
| CMSIS (Core, DSP, NN, RTOS2) | github.com/ARM-software/CMSIS_6 | Standard register/intrinsic layer used throughout this skill |

## Secondary official material

- *Cortex-M Generic User Guides* (one per core family, e.g. DUI 0553 for
  M4): gentler programmer-model summaries than the ARM ARM.
- *Armv8-M Security Extensions: Requirements on Development Tools*
  (ECM 0359818): CMSE compiler contract used in `10`.
- Arm Knowledge Base articles: "Secure stack sealing" advisory, fault
  analysis app notes.
- Application Note AN209 (Cortex-M faults) and Joseph Yiu's *Definitive
  Guide* series (books, non-normative but reliable).

## Nomenclature rules

- **Architecture** names: ARMv6-M / ARMv7-M / ARMv7E-M (DSP) / ARMv8-M
  baseline / ARMv8-M mainline / ARMv8.1-M. **Core** (product) names:
  Cortex-M0…M85. Do not mix ("ARMv7 core", "Cortex-M architecture").
- GCC/Clang spell them `-march=armv7e-m`, `-mcpu=cortex-m4`.
- "Thumb-2" = the mixed 16/32-bit instruction *technology*, not a separate
  state: Cortex-M has only Thumb state.
- FPU names: FPv4-SP-D16 (M4), FPv5-SP-D16 / FPv5-D16 (M7+), per `09`.
- Helium = M-Profile Vector Extension (MVE); Neon does not exist on
  M-profile.

## How to resolve a conflict

1. Chip behavior question → silicon vendor reference manual + errata sheet.
2. Core option / cycle question → core TRM.
3. ISA / encoding / architectural behavior → the matching ARM ARM
   (DDI 0419 / 0403 / 0553).
4. C/asm interface → AAPCS32, ACLE, CMSIS headers.
This skill's references summarize but never override those documents.
