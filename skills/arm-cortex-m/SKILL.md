---
name: arm-cortex-m
description: >
  ARM Cortex-M embedded microcontroller architecture and instruction set reference.
  Covers the Thumb/Thumb-2 instruction sets, register and programmer models,
  memory system, exceptions/NVIC, FPU, DSP extensions, TrustZone security,
  GCC/Clang assembly syntax, optimization and code-generation guidelines for
  all Cortex-M profiles (M0/M0+/M1, M3/M4/M7, M23/M33/M35P/M55/M85).
  Use when writing, reviewing, optimizing, disassembling, or explaining
  bare-metal or RTOS code, startup code, linker scripts, or interrupt
  handlers targeting ARM Cortex-M cores.
---

# ARM Cortex-M — Architecture & Instruction Set

## Purpose

Provide a dense, factual reference on ARM Cortex-M microcontrollers:
architecture, Thumb/Thumb-2 instruction set, programmer model, memory
system, exceptions, FPU/DSP extensions, security, and code generation.
For any question about Cortex-M embedded code (assembly, bare-metal C,
startup, NVIC, disassembly), consult these references **before** answering.

## Companion skills

- [arm-cortex-m-reverse-engineering](../arm-cortex-m-reverse-engineering/SKILL.md):
  reconstruct existing firmware behavior from binaries and runtime evidence.
- [arm-cortex-m-memory-analysis](../arm-cortex-m-memory-analysis/SKILL.md):
  investigate memory maps, placement, usage, protection and corruption.

Use this skill for architectural semantics; consult the relevant companion
when the task calls for its investigation methodology.

## Covered profiles

| Architecture | Cores | Instruction set |
|---|---|---|
| ARMv6-M | M0, M0+, M1 | 16-bit Thumb subset (~56 instructions) |
| ARMv7-M | M3, M4, M7 | Full Thumb-2 (16- + 32-bit), optional DSP (M4/M7), optional FPU |
| ARMv8-M | M23, M33, M35P, M55, M85 | Thumb-2, TrustZone, Helium/MVE (M55/M85), optional DSP/FPU (M33/M35P) |

Availability tags used throughout the references:
`[v6]` ARMv6-M (baseline) · `[v7]` ARMv7-M · `[v7+]` ARMv7-M and ARMv8-M ·
`[v8]` ARMv8-M only · `[DSP]` DSP extension (M4/M7/M33/M35P/M55/M85) ·
`[FP]` single-precision FPU · `[FP64]` double-precision FPU ·
`[MVE]` M-profile Vector Extension (Helium) · `[TZ]` TrustZone (all ARMv8-M cores)

## Reference index

| Topic | File |
|---|---|
| Overview, families, pipeline, buses, system components | `references/01-architecture.md` |
| Registers, modes, privilege, stack pointers | `references/02-programmer-model.md` |
| Thumb/Thumb-2 mnemonics and encodings | `references/03-thumb-instruction-set.md` |
| Memory addressing, offsets, literals | `references/04-addressing-modes.md` |
| Condition codes, APSR flags, IT blocks | `references/05-conditions-and-flags.md` |
| Memory map, alignment, ordering, bit-banding, MPU | `references/06-memory-system.md` |
| NVIC, priorities, vectors, tail-chaining, faults | `references/07-exceptions-and-interrupts.md` |
| AAPCS: saved registers, argument passing | `references/08-function-calling-conventions.md` |
| FPU and SIMD DSP instructions | `references/09-fpu-and-dsp.md` |
| TrustZone, secure/non-secure state, SAU | `references/10-trustzone-and-security.md` |
| GNU as syntax, directives, sections, .syntax unified | `references/11-gnu-assembler.md` |
| Optimization at C and assembly level, volatile pitfalls | `references/12-optimization.md` |
| Debug, DWT, disassembly, reading listings | `references/13-debugging-and-disassembly.md` |
| Per-profile instruction availability matrix | `references/14-instruction-availability.md` |
| Code-generation rules (do / don't) | `references/15-code-generation-guidelines.md` |
| Official ARM standards and nomenclature | `references/16-authoritative-references.md` |
| Raw Thumb opcode decoding from flash/memory dumps | `references/17-binary-encoding-and-decoding.md` |

## Rules for the agent

1. **Identify the target profile first.** M0 ≠ M4: many instructions
   (32-bit encodings, IT blocks, divide) do not exist on ARMv6-M. When in
   doubt, target the lowest common denominator (ARMv6-M) or check
   `14-instruction-availability.md`.
2. **Always verify instruction availability** against
   `14-instruction-availability.md` before using it in example code.
3. GNU assembly: always use `.syntax unified` and thumb state. See `11-gnu-assembler.md`.
4. For inline or standalone assembly, follow AAPCS (`08`) and the rules in
   `15-code-generation-guidelines.md`.
5. Binary encodings given in the references are indicative; the authoritative
   source is the ARM Architecture Reference Manual (see `16`).
6. To decode raw bytes (flash dump, memory read) into instructions, follow
   the halfword-based procedure in `17-binary-encoding-and-decoding.md`,
   then cross-check instruction availability against `14`.

