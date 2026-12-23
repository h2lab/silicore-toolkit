# 14 — Authoritative references

Statements in this skill are indicative; these documents are the ground
truth for memory architecture and per-device memory maps. Published by
Arm Ltd. on developer.arm.com unless noted.

## Architecture Reference Manuals (normative memory model)

| Document | Arm ID | Covers |
|---|---|---|
| ARMv6-M Architecture Reference Manual | DDI 0419 | M0, M0+, M1 memory model, PMSAv6 option |
| ARMv7-M Architecture Reference Manual | DDI 0403 | M3, M4, M7 memory model, PMSAv7, bit-banding, fault model |
| ARMv8-M Architecture Reference Manual | DDI 0553 | M23, M33, M35P, M55, M85; PMSAv8, SAU/IDAU, stack limits, SecureFault |

Relevant normative sections: system address map, memory types and
ordering, protected memory system architecture (PMSA), security
attribution, fault status and address registers.

## Core TRMs (implementation-defined memory features)

| Core | Arm ID | Memory-relevant content |
|---|---|---|
| Cortex-M0 | DDI 0432 | No MPU option details, fixed map |
| Cortex-M0+ | DDI 0484 | MPU option, single-cycle I/O port |
| Cortex-M3 | DDI 0337 | Bit-band implementation, MPU |
| Cortex-M4 | DDI 0439 | Bit-band, MPU, FPU stacking sizes |
| Cortex-M7 | DDI 0489 | Caches, ITCM/DTCM, AXI/TCM interfaces, ECC |
| Cortex-M23 | DDI 0550 | Baseline PMSAv8, MPU/SAU options |
| Cortex-M33 | 100230 | Mainline PMSAv8, SAU/IDAU integration |
| Cortex-M55 | 101051 | TCMs, caches, MVE memory behavior |
| Cortex-M85 | 101924 | TCMs, caches, PACBTI |

The TRM states which memory features are configuration options (MPU
region count, TCM sizes, cache sizes); only the silicon vendor document
states what a given chip instantiated.

## Silicon vendor documentation (per-device ground truth)

For every capacity, sector map, alias, remap, option-byte and protection
question, the authoritative chain is:

1. Device **reference manual**: memory map, flash controller, option
   bytes, remap logic, vendor protection units.
2. Device **datasheet**: populated memory sizes per part number,
   electronic signature registers.
3. Device **errata sheet**: memory-system deviations (cache, flash
   wait-state, MPU errata).
4. **CMSIS-SVD** file: machine-readable peripheral map — convenient but
   not normative; validate against the reference manual on conflict.

Part-number decoding alone is insufficient: confirm against the
electronic signature / flash-size registers documented in 1–2.

## Standards and companion material

| Document | ID | Relevance |
|---|---|---|
| AAPCS32 | IHI 0042 (`abi-aa` on GitHub) | Stack alignment and usage contract |
| ELF for the Arm Architecture (AAELF32) | IHI 0044 | Segment/section semantics, LMA/VMA |
| Armv8-M Security Extensions: Requirements on Development Tools | ECM 0359818 | CMSE memory implications |
| CMSIS 6 | github.com/ARM-software/CMSIS_6 | Register layer, SVD format definition |
| Application Note AN209 | Arm KB | Cortex-M fault analysis |
| *The Definitive Guide to Arm Cortex-M* series (J. Yiu) | books | Non-normative but reliable memory-system treatment |

## Companion skills

- `arm-cortex-m` — architectural memory system (`06-memory-system.md`),
  exceptions and fault frames (`07-exceptions-and-interrupts.md`),
  TrustZone (`10-trustzone-and-security.md`), authoritative-reference
  details (`16-authoritative-references.md`).
- `arm-cortex-m-reverse-engineering` — firmware layout reconstruction
  (`02-firmware-memory-layout.md`), dynamic GDB analysis
  (`09-dynamic-analysis-with-gdb.md`), fault workflow
  (`10-interrupt-and-fault-analysis.md`), reporting conventions
  (`16-reporting-and-confidence.md`).

## Conflict resolution

1. Populated memory / sector map / remap behavior → vendor reference
   manual + datasheet + errata for the confirmed part.
2. Core memory options (MPU regions, TCM, cache) → core TRM.
3. Architectural memory model, PMSA, fault semantics → the matching
   ARM ARM (DDI 0419 / 0403 / 0553).
4. ELF/stack contracts → AAELF32, AAPCS32.

This skill's references summarize but never override those documents.
Runtime observations on the actual target override expectations from
any document — but only for what was actually observed.
