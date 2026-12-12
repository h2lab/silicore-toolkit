# 03 — Memory regions, aliases and address windows

## Objective

Distinguish physical memories from the address windows that expose them,
and detect aliasing, remapping and mirroring before drawing conclusions
about capacity, usage or corruption.

A single physical memory visible through two windows is one memory.
Treating it as two corrupts usage metrics, probe interpretation and
corruption analysis.

## Common alias and remap mechanisms

| Mechanism | Typical behavior | Found on |
|---|---|---|
| Boot remap | Flash, system ROM or SRAM mirrored at 0x00000000 depending on boot pins/option bits | Most MCU families |
| Flash native + alias | Same flash at 0x00000000 and 0x08000000 (or vendor base) | STM32 and others |
| Bit-band alias | 1 MB at 0x20000000/0x40000000 aliased as 32 MB word regions at 0x22000000/0x42000000 | M3/M4 only |
| TCM windows | ITCM/DTCM at dedicated bases, possibly overlapping backing RAM | M7/M55/M85 |
| SRAM mirroring | Partially decoded address lines mirror RAM across a window | Smaller devices |
| Secure/Non-secure alias | Same memory at S and NS addresses selected by IDAU/SAU | ARMv8-M with TrustZone |
| External memory remap | FMC/QSPI regions remappable to 0x00000000 or moved | Devices with external buses |

Architectural details of bit-banding and TCMs are in `arm-cortex-m`
reference `06-memory-system.md`.

## Alias detection procedure

Only with approval, on RAM-class regions, and never on peripheral space:

1. Read the same offset through both suspected windows; identical values
   are *consistent with* aliasing, not proof.
2. Read several offsets, including ones with non-trivial content
   (startup-initialized data, not just zeros).
3. If a diagnostic-only constraint allows a write test and the user
   approves: write a marker through window A, read through window B,
   then **restore the original value**. This is the only conclusive
   read/write test and it violates the never-modify rule unless
   explicitly approved.
4. Without write approval, correlate documented remap configuration
   (boot pins, SYSCFG/option registers via `svd show <device>`) with the
   read observations and report the alias as HIGH, not CONFIRMED.

## Remap state is configuration-dependent

The active mapping can change with:

- Boot pins and option bytes sampled at reset.
- Vendor remap registers (SYSCFG, matrix remap and similar).
- VTOR, which moves the vector table without remapping memory —
  do not confuse the two.
- TrustZone security attribution (see `08-memory-protection.md`).

Record the configuration under which the map was observed. A map
captured after a bootloader ran may not describe the reset-time mapping.

## Address windows vs populated memory

A manufacturer window (for example "SRAM2: 0x2001C000–0x2001FFFF") is a
decoder allocation. On a given part:

- The window may be fully, partially or not populated.
- Reads in an unpopulated window may fault, read-as-zero or mirror.
- `memmap bases [<manufacturer>]` output is indicative only and is never
  automatically probed; treat it as the Manufacturer evidence class.

## Reporting aliases

In the memory map, model one physical memory with multiple windows:

| Physical memory | Window | Range | Role | Evidence |
|---|---|---|---|---|
| Main flash | native | | XIP, vector source after remap | |
| Main flash | boot alias | 0x00000000–… | reset fetch | |

State which window the firmware actually uses (symbols, VTOR, PC
observations) and which addresses appear in pointers at runtime.

## Next steps

Load `01-memory-map.md` to integrate alias findings into the map, or
`09-flash-and-nvm.md` for flash-specific organization.
