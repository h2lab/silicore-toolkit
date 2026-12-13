# 02 — ELF and linker layout

## Objective

Determine where the firmware image places code and data, both as stored
(load addresses) and as executed (runtime addresses), and reconcile that
layout with the target memory map.

## Address vocabulary

Keep these strictly separate in notes and reports:

- **VMA** (virtual/runtime address): where a section lives during
  execution; what symbols and debug info refer to.
- **LMA** (load address): where the section's bytes are stored in the
  image, typically flash.
- **File offset**: byte position in the ELF file; unrelated to either.

On Cortex-M firmware, `.data` is the canonical VMA ≠ LMA case: stored in
flash at its LMA, copied to RAM at its VMA by startup code
(see `07-memory-initialization.md`).

## Segment-first analysis

Program headers are authoritative for what gets loaded; section names
are conventions. Analyze in this order:

1. `readelf -l` (or pyelftools): enumerate `PT_LOAD` segments with
   `p_paddr` (LMA), `p_vaddr` (VMA), `p_filesz`, `p_memsz`.
2. `p_memsz > p_filesz` indicates zero-fill (`.bss`-like) content.
3. Map sections to segments; flag sections outside any load segment
   (debug, comment, no-load).
4. Only then interpret section names.

The ELF describes the build artifact, not the device. When a live target is
connected through the Silicore dashboard, the `firmware_identity_check` agent
tool reads these `PT_LOAD` segments back from the target at their LMA,
compares digests and returns an explicit confirmed / partial / divergent /
unverifiable verdict — use it before treating the ELF layout as evidence of
target contents.

## Section classification

| Category | Typical sections | Placement |
|---|---|---|
| Executable code | `.text`, `.isr_vector`, vendor ramfunc sections | Flash VMA=LMA, or RAM VMA with flash LMA |
| Read-only data | `.rodata`, literal pools | Flash, VMA=LMA |
| Initialized data | `.data` | RAM VMA, flash LMA |
| Zero-initialized | `.bss`, `COMMON` | RAM, no file content |
| Stack/heap reservations | `.stack`, `.heap`, linker symbols only | RAM, often NOLOAD |
| No-load / reserved | `.noinit`, retention RAM sections | RAM, not touched at startup |
| Debug-only | `.debug_*`, `.comment`, `.ARM.attributes` | Not loaded |

Vendor startup files vary; verify each section's flags (`A`, `X`, `W`,
NOLOAD) instead of trusting its name.

## Linker-script correlation

When the linker script (`.ld`) is available:

- Extract `MEMORY` regions (origin, length) as a *declared* evidence
  class for the memory map (`01-memory-map.md`).
- Extract symbols used by startup code: `_sidata`/`__etext`,
  `_sdata`/`_edata`, `_sbss`/`_ebss`, `_estack`/`__StackTop`,
  `__HeapBase`/`__HeapLimit` or equivalents.
- Check `AT()`/`AT>` usage to confirm LMA placement of `.data`.
- Note `PROVIDE` defaults that may be overridden by the build.

The map file (`-Map=`) gives the resolved placement and per-object
contribution; prefer it over the script for actual sizes.

## Consistency checks

- Every load segment's LMA range fits in a flash/ROM region of the map.
- Every VMA range fits in a region of the correct kind.
- Vector table is at the expected boot location or a VTOR-compatible,
  properly aligned address.
- `_estack` (initial SP) matches word 0 of the vector table and lies at
  or below the top of a real RAM region.
- No two segments overlap in LMA space (common error with manually
  placed sections).
- Gaps between flash sections: deliberate (bootloader/app partition,
  NVM reservation) or accidental? Record which, with evidence.

## Static footprint

Compute from segments, not from `size`'s defaults alone:

- Flash usage: sum of `p_filesz` over load segments with flash LMA.
- RAM usage (static): sum of `p_memsz` over RAM-VMA segments, plus
  stack/heap reservations that exist only as linker symbols.

Report static footprint separately from runtime usage
(`04-runtime-memory-analysis.md`); linker reservations are not
consumption measurements.

## Next steps

Load `07-memory-initialization.md` to verify the startup copy/zero loops
match this layout, or `13-memory-usage-reporting.md` for footprint
reporting.
