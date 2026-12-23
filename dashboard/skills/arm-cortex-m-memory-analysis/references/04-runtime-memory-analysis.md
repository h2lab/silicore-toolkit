# 04 — Runtime memory analysis

## Objective

Determine how the firmware actually uses memory while executing: which
regions are live, where pointers lead, and whether runtime addresses are
consistent with the static layout and the validated memory map.

Prerequisites: a validated memory map (`01-memory-map.md`) and the ELF
layout (`02-elf-and-linker-layout.md`).

## Ground rules

- Inspect a **stopped** target; values read while running are skewed and
  non-atomic across words.
- Reads are evidence of readability and current content only; they prove
  neither write nor execute permission.
- Never scan address space indiscriminately; read at symbol- or
  pointer-derived addresses, or through `memmap probe --known`.
- MMIO reads can have side effects; use `svd show <device> <register>`
  with documented access semantics instead of raw reads where possible.

## Core runtime anchors

Collect first, as they anchor every other observation:

| Anchor | Source | Checks |
|---|---|---|
| PC | `info registers` | Falls in an executable, mapped region |
| SP (current) | `info registers` | Falls in RAM; see `05-stack-analysis.md` for MSP/PSP |
| MSP / PSP | GDB register access | Both in RAM; which one is active |
| LR / stacked return addresses | registers, backtrace | Executable regions, Thumb bit set |
| VTOR | 0xE000ED08 | Points to an aligned vector table in a mapped region |

## Pointer analysis

For each pointer of interest (globals, structure fields, stacked words):

1. Classify its target region using the validated map: flash constant,
   static RAM, stack, heap, MMIO, unmapped.
2. Check alignment against the pointed-to type.
3. Check the Thumb bit for function pointers (bit 0 set; target in
   executable memory at `address & ~1`).
4. For buffers, check that `pointer + length` stays inside one region.
5. Flag: null and near-null pointers, pointers into `.text` used as data
   (may be legitimate `rodata`), pointers into freed or out-of-scope
   stack frames, pointers into unmapped space.

A pointer into an unexpected region is a finding to explain, not
automatically a bug: linker-placed ramfuncs, DMA descriptors in special
RAM and flash-resident tables are common legitimate cases.

## Live data inspection

- Prefer symbolic access (`print`, `x/<n><f> &symbol`) over raw
  addresses; it validates the ELF/runtime correlation at the same time.
- Compare `.data` variables against their flash initializers (LMA copy)
  to detect missed or corrupted initialization
  (`07-memory-initialization.md`).
- For `.bss`, nonzero content before first use indicates skipped
  zeroing, `.noinit` misplacement or corruption.
- Watchpoints (`watch`, `rwatch`, `awatch`) identify which code touches
  a location; hardware watchpoint count is limited (typically 2–4 DWT
  comparators).

## Static vs runtime correlation

Build and check this correlation table:

| Object | ELF VMA | Runtime address | Match | Notes |
|---|---|---|---|---|

Mismatches indicate: wrong ELF for the running firmware, position-
independent or relocated code, a bootloader/app confusion, or an alias
window difference (`03-memory-regions-and-aliases.md`). Identify which
before continuing — every later analysis depends on it.

## DMA and non-CPU masters

Memory can change without CPU stores. When values change "on their own"
on a stopped core, consider DMA, other cores and debugger writes before
concluding corruption. Inventory active DMA channels and their
source/destination/count registers via SVD. On M7-class parts, stale
data may instead be a cache-coherence effect (`arm-cortex-m`
`06-memory-system.md`).

## Next steps

Load `05-stack-analysis.md` or `06-heap-analysis.md` for the dynamic
regions, or `10-memory-corruption.md` when observations contradict the
expected state.
