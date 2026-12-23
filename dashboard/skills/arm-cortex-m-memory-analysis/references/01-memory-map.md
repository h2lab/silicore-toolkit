# 01 — Memory map reconstruction and validation

## Objective

Build a validated memory map of the target: which address ranges exist,
what backs them, how they were established and with what confidence.

The memory map is the foundation of every other analysis in this skill.
Do not run stack, heap, protection or corruption analyses against an
unvalidated map.

## Evidence classes

Keep evidence sources separate and never silently merge them:

| Class | Source | Trust level |
|---|---|---|
| Architectural | Fixed Cortex-M 4 GB region layout | Defines defaults, not populated memory |
| Declared | GDB/debug-server memory map, linker script, ELF segments | Describes intent, not silicon |
| Manufacturer | Vendor base-address windows, datasheets, SVD | Hypothesis until confirmed on target |
| Observed | Bounded read probes, runtime accesses | Proves readability at sampled points only |

A region is **validated** only when at least two independent classes
agree and no class contradicts them. Record conflicts explicitly
(for example a declared RAM size larger than the observed one).

The architectural region layout (Code, SRAM, Peripheral, External, PPB)
is documented in `arm-cortex-m` reference `06-memory-system.md`. Do not
restate it; cite it.

## Toolkit workflow

Use the silicore-toolkit `memmap` command as the primary interface:

1. `lscpu` — identify the core, CPUID and electronic signature.
2. `memmap discover [--vendor <manufacturer>] [--verify]` — collect
   context, ELF/GDB/SVD/DAP metadata and vendor candidates.
3. `memmap show [--brief]` — review detailed evidence or the probable
   memory-map table.
4. `memmap bases [<manufacturer>]` — list indicative manufacturer base
   addresses. These are never automatically probed.
5. `memmap probe --known [--stride <bytes>] [--max-reads <n>]
   [--timeout <seconds>]` — bounded, read-only sampling of known regions.
6. `memmap probe --range <start>:<end> --allow-unsafe ...` — explicit
   ranges only, with explicit user approval, never over peripheral space
   unless the user accepts the side-effect risk.
7. `memmap report <output.json>` — export declarations, context and
   observations for the final report.

Probing samples points; it does not establish exact boundaries. A
successful read at `base` and `base + N` does not prove the interval
between them is populated or contiguous.

## Boundary determination

Exact region boundaries require one of:

- Authoritative device documentation matched to a confirmed part number.
- A device-reported size register (for example flash-size registers)
  read at its documented address.
- Converging read/fault behavior from bounded probes, reported as an
  interval, not a point.

Never infer physical capacity from a manufacturer address window or an
ELF section inventory alone. A 512 KB window may contain a 128 KB part;
an ELF using 64 KB of RAM proves nothing about total RAM.

## Alias detection

Before concluding two regions are distinct memories, test the aliasing
hypothesis (see `03-memory-regions-and-aliases.md`). A boot-remapped
flash at 0x00000000 and the same flash at its native base must appear in
the map as one physical memory with two windows.

## Map record format

| Start | End | Kind | Physical backing | Evidence | Confidence | Notes |
|---|---|---|---|---|---|---|
| | | rom-or-flash / ram / mmio / reserved / unknown | | classes used | CONFIRMED/HIGH/MEDIUM/LOW | boundary status, aliases |

Mark estimated boundaries explicitly. `unknown` is a valid kind; do not
replace it with a guess.

## Validation checklist

- Initial vector-table SP falls in a mapped RAM region.
- Reset handler and VTOR-relative vectors fall in executable regions.
- ELF load segments fit inside mapped regions.
- Runtime SP, PC and observed pointers fall in mapped regions.
- Declared and observed region kinds do not conflict.
- Every CONFIRMED boundary cites its authoritative source.

## Next steps

Load `02-elf-and-linker-layout.md` to correlate the map with the firmware
image, or `03-memory-regions-and-aliases.md` for alias and remap analysis.
