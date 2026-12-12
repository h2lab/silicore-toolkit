# 07 — Memory initialization and relocation

## Objective

Verify that startup code establishes the memory state the rest of the
firmware assumes: `.data` copied, `.bss` zeroed, ramfuncs relocated,
vector table placed, and special regions deliberately left untouched.

Many "random corruption" reports are actually initialization gaps.

## Canonical Cortex-M startup sequence

1. Hardware loads SP from vector word 0 and PC from vector word 1.
2. Reset handler optionally configures clocks/FPU first.
3. Copy loop: `.data` from flash LMA (`_sidata`-style symbol) to RAM VMA
   (`_sdata`..`_edata`).
4. Zero loop: `.bss` (`_sbss`..`_ebss`).
5. Optional: copy ramfunc sections, initialize additional RAM banks,
   enable caches/TCM, set VTOR.
6. Runtime init (`__libc_init_array`, C++ constructors) then `main`.

Vendor startup files and RTOS ports vary the order and symbol names.
Recover the actual sequence from the reset handler's disassembly or
source, not from this template.

## Verification procedure

With the ELF layout from `02-elf-and-linker-layout.md`:

1. Match the copy/zero loop bounds (symbols or literal-pool addresses)
   against the linker's `.data`/`.bss` boundaries. Off-by-one-section
   mismatches occur when linker scripts are edited without updating
   startup code.
2. Break after initialization (for example at `main`) and sample:
   `.data` variables equal to their flash initializers; `.bss` words
   zero.
3. Confirm each extra RAM bank the ELF places content in is covered by
   a copy/zero loop. Secondary banks (SRAM2, DTCM, backup SRAM) silently
   missed by startup code are a classic failure.
4. Confirm `.noinit`/retention sections are *excluded* from zeroing —
   being zeroed is the bug there.

## Vector table placement

- VTOR (0xE000ED08) must point to the active table; required alignment
  is the next power of two ≥ vectors × 4, minimum 128 bytes.
- Firmware that copies vectors to RAM must do so before setting VTOR,
  with a `DSB; ISB` after the write.
- A bootloader hands over with its own VTOR value; verify the
  application sets its own before enabling interrupts. A fault vectoring
  through a stale table produces misleading crash signatures.
- On v6-M without VTOR (Cortex-M0), the table is fixed at 0x00000000 and
  remap hardware is the only relocation mechanism
  (`03-memory-regions-and-aliases.md`).

## Ramfunc and relocation checks

For code executed from RAM (flash programming routines, hot paths):

- The flash LMA copy and the RAM VMA must both exist; calls must target
  the VMA with the Thumb bit set.
- On M7-class cores, copying code to RAM requires cache maintenance and
  an ISB before execution; check it is present.

## Bootloader/application boundaries

When two images share the device:

- Identify each image's `.data`/`.bss` coverage: a bootloader's
  initialized state is dead after jumping to the application.
- Verify the application re-initializes SP (vector word 0) and VTOR at
  entry, and that the bootloader de-initializes what it must
  (interrupts disabled, peripherals quiesced) before the jump.
- Shared no-init areas used to pass data across resets must be excluded
  from both images' zero loops and covered by integrity checks.

## Failure signatures

| Observation | Likely initialization cause |
|---|---|
| Global has initializer value only after reflash, wrong after reset | `.data` copy bounds wrong |
| `.bss` variable nonzero at first use | zero loop gap or `.noinit` misplacement |
| Works under debugger load, fails from power-on | debugger loaded VMA content that startup never copies |
| Crash on first interrupt after boot handover | stale VTOR |
| Secondary-bank data garbage | bank missing from copy/zero loops |

## Next steps

Load `04-runtime-memory-analysis.md` to validate post-init state, or
`05-stack-analysis.md` for initial stack placement checks.
