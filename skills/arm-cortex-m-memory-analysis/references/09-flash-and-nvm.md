# 09 — Flash and non-volatile memory

## Objective

Reconstruct the organization of flash and other non-volatile memory:
banks, sectors, option/configuration areas, OTP, and how the firmware
partitions and uses them.

## NVM inventory

Candidate NVM on a Cortex-M device; presence is MCU-specific:

| Kind | Typical traits |
|---|---|
| Main flash | XIP code storage; sector/page erase granularity |
| Information/system flash | Vendor bootloader ROM, calibration data |
| Option bytes / user configuration | Boot config, readout/write protection, watchdog defaults |
| OTP | One-time programmable; keys, serials, lock bits |
| Data flash / EEPROM | Smaller write granularity; wear-managed data |
| External NVM | QSPI/OSPI flash (possibly memory-mapped XIP), SPI EEPROM |

Record for each: base, size, erase granularity, write granularity and
alignment, and the evidence source. Sector maps are frequently
non-uniform (small boot sectors + large sectors); never assume uniform
sector size without documentation.

## Establishing real flash size

In decreasing strength:

1. Device flash-size register (many vendors expose one; find it via the
   SVD or reference manual, read it at its documented address).
2. Part-number decode confirmed against the electronic signature
   (`lscpu`).
3. Bounded read probes near the expected end — interpret with care:
   out-of-bounds flash reads may bus-fault, RAZ or wrap
   (`03-memory-regions-and-aliases.md`).

A manufacturer window or ELF image size is never evidence of capacity.

## Logical partitioning

Reconstruct how the firmware divides flash:

- Bootloader / application / secondary-slot partitions (update schemes:
  MCUboot-style slots, A/B banks, vendor DFU regions).
- Configuration/parameter pages, wear-leveled logs (look for page
  headers, sequence numbers, FF-erased tails).
- Integrity metadata: CRCs, signatures, image headers and trailers.

Evidence: linker scripts and map files, image headers found in dumps,
erase-state boundaries (0xFF runs at sector granularity), and update
code referencing fixed addresses.

## Erased-state reasoning

- Erased NOR flash reads 0xFF (erased-state 0x00 exists on some data
  flash — check the documentation).
- A sector-aligned block of 0xFF is *consistent with* never-programmed
  or erased, and bounds the used footprint.
- Partially 0xFF tails inside a page may just be padding; do not infer
  erase operations from them.

## Firmware identity cross-check

An ELF image, map file or local metadata never proves what is programmed in
flash. With the Silicore dashboard connected, run the
`firmware_identity_check` agent tool: it reads each loadable ELF region back
from the target at its LMA, compares content digests and symbol addresses,
and reports an explicit confirmed / partial / divergent / unverifiable
verdict with per-region reasons. Record the verdict and the compared ranges
as evidence; it covers only the regions actually read back.

## Protection and lock state

Readout protection (RDP-style), write protection, secure/hide-protect
areas and OTP lock bits determine both CPU and *debugger* access:

- Read the relevant option/lock registers via `svd show` where defined.
- Debug-port reads failing over flash while SRAM reads succeed is a
  readout-protection signature — but verify against the documented
  protection behavior for the confirmed part before concluding.
- Report protection state as part of the security posture
  (`secscan audit` covers security-relevant configuration where
  supported).

## Safety rules for NVM

- Reading memory-mapped flash is generally safe; reading flash
  *controller registers* may not be (key registers, status with
  side effects).
- Never issue erase/program operations during analysis. Flash writes
  from a debugger are target modifications requiring explicit approval
  and are never part of a diagnostic-only investigation.
- OTP is irreversible by definition; treat any write path to it as
  critical in reviews.
- XIP external flash: reads through the memory-mapped window can stall
  or misbehave while the controller is reconfigured; check controller
  state first.

## NVM record

| Region | Range | Granularity (erase/write) | Content | Protection | Evidence | Confidence |
|---|---|---|---|---|---|---|

## Next steps

Load `03-memory-regions-and-aliases.md` for boot remap of flash windows,
or `08-memory-protection.md` for protection configuration analysis.
