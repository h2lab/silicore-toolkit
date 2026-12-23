# 06 — Memory System

For target-specific map reconstruction, aliases, usage and protection
analysis, consult
[arm-cortex-m-memory-analysis](../../arm-cortex-m-memory-analysis/SKILL.md).

## Architectural memory map (4 GB, fixed regions)

| Range | Name | Default attributes | Typical use |
|---|---|---|---|
| 0x00000000–0x1FFFFFFF | Code | Normal, cacheable, executable | Flash, boot ROM, ITCM |
| 0x20000000–0x3FFFFFFF | SRAM | Normal, cacheable, executable | On-chip RAM, DTCM |
| 0x40000000–0x5FFFFFFF | Peripheral | Device, XN | Vendor peripherals |
| 0x60000000–0x9FFFFFFF | External RAM | Normal, executable | SDRAM, QSPI-XIP |
| 0xA0000000–0xDFFFFFFF | External device | Device, XN | External buses |
| 0xE0000000–0xE00FFFFF | PPB | Strongly-ordered, XN, privileged | SCB, NVIC, SysTick, MPU, debug |
| 0xE0100000–0xFFFFFFFF | Vendor/system | Device, XN | Vendor-specific |

Sources: [Arm Cortex-M4 Generic User Guide, §2.2](https://developer.arm.com/documentation/dui0553/latest)
and [Arm Cortex-M33 processor memory map](https://developer.arm.com/documentation/100235/0100/The-Cortex-M33-Processor/Memory-model/Processor-memory-map).
These regions describe the default map, not proof that memory or a device is
present at a particular address. MPU configuration can change the attributes.

- XN (eXecute Never) regions fault on instruction fetch regardless of MPU.
- Memory types: **Normal** (reorderable, cacheable), **Device** (no
  reordering between accesses to the same device, no speculative reads),
  **Strongly-ordered** (v7; v8-M models it as Device-nGnRnE).

## Key PPB addresses

| Address | Register |
|---|---|
| 0xE000E010 | SYST_CSR (SysTick control) |
| 0xE000E100+ | NVIC_ISER (see `07`) |
| 0xE000ED00 | CPUID |
| 0xE000ED04 | ICSR (pend/active exception state) |
| 0xE000ED08 | VTOR (vector table offset) |
| 0xE000ED0C | AIRCR (reset request, PRIGROUP, endianness bit) |
| 0xE000ED24 | SHCSR (fault enables) |
| 0xE000ED28 | CFSR (fault status, see `07`) |
| 0xE000ED88 | CPACR (FPU enable, see `09`) |
| 0xE000ED90 | MPU_TYPE |

## Endianness and alignment

- Cortex-M cores are little-endian in practice (byte-invariant BE-8 is an
  implementation option almost never used). Instruction fetches are always
  little-endian.
- Alignment rules: see table in `04`. SCB CCR.UNALIGN_TRP turns unaligned
  single accesses into UsageFaults on v7+/mainline.

## Memory ordering and barriers

Single-core in-order pipelines still buffer writes; DMA, other masters and
the debugger see memory asynchronously.

| Barrier | Guarantees |
|---|---|
| DMB | Order memory accesses before vs after the barrier |
| DSB | DMB + completion: all prior accesses finished before continuing |
| ISB | Flush pipeline: subsequent instructions re-fetched |

Required sequences:

- After writing CONTROL, VTOR, SCB vector-affecting registers, or enabling
  the MPU/FPU: `DSB; ISB`.
- Before WFI/WFE when preceding stores must land: `DSB`.
- After the last descriptor store, before starting a DMA: `DMB` (or `DSB`).
- Around AIRCR.SYSRESETREQ: `DSB` before, endless loop after.

## Bit-banding (M3/M4 **only**)

- 1 MB bit-band regions at 0x20000000 (SRAM) and 0x40000000 (peripherals)
  alias to 32 MB word regions at 0x22000000 / 0x42000000.
- Alias word address = alias_base + (byte_offset × 32) + (bit_number × 4).
  Writing 0/1 to the alias word atomically clears/sets the bit.
- Not present on M0/M0+/M7/ARMv8-M. Portable code should use LDREX/STREX or
  interrupt masking instead.

## MPU

| | PMSAv7 (ARMv6/7-M) | PMSAv8 (ARMv8-M) |
|---|---|---|
| Region definition | base + power-of-2 size (32 B–4 GB), 8 subregions | base/limit, 32-byte granularity |
| Overlap | higher region number wins | overlaps are **not allowed** |
| Attributes | per-region bitfields (TEX/S/C/B, AP, XN) | MAIR attribute indirection + SH/AP/XN |
| Typical regions | 8 (0 on many M0) | 8–16 per security state |

- MPU_CTRL.PRIVDEFENA = 1 keeps the default map for privileged code;
  without it, any access outside enabled regions faults.
- Enable sequence: configure regions → MPU_CTRL.ENABLE → `DSB; ISB`.
- MemManage fault on violation (escalates to HardFault if disabled or on
  v6-M which has no separate MemManage handler).

## Caches and TCM (M7/M55/M85)

- Optional L1 I/D caches, maintained through SCB cache operations
  (`SCB_EnableDCache`, `SCB_CleanDCache_by_Addr`, …).
- DMA coherence is **manual**: clean D-cache before DMA reads from memory,
  invalidate before CPU reads DMA-written buffers, or place buffers in
  DTCM / non-cacheable MPU regions.
- TCMs are not cached and not visible to some DMA masters — check the
  vendor manual before pointing a DMA at ITCM/DTCM.

## Exclusive accesses

- LDREX/STREX `[v7+]` implement atomics; the local monitor is cleared by
  CLREX, exceptions, and any STREX. Context switches must execute CLREX.
- On v6-M there are no exclusives: use PRIMASK critical sections.

## Agent watchpoints

- Code touching 0xE000Exxx from unprivileged mode faults (or is RAZ/WI);
  NVIC/SysTick configuration belongs in privileged code.
- Bit-banding on an M7 or M33: the alias region is just invalid memory —
  BusFault. Grep for 0x22000000/0x42000000 when porting from M3/M4.
- A "DMA sends stale data" bug on M7 is almost always a missing D-cache
  clean/invalidate or a buffer not 32-byte aligned/sized (cache line).
- PMSAv8 rejects overlapping regions that were legal on PMSAv7: MPU tables
  need rework when porting M4 → M33.
- Vector table placed by VTOR must be aligned to the next power of two ≥
  (number of vectors × 4), at least 128 bytes.
