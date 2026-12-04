# 01 — Cortex-M Architecture

## Families and architectures

| Profile | Cores | Architecture | Key notes |
|---|---|---|---|
| Baseline | M0, M0+, M1 | ARMv6-M | 16-bit Thumb subset, no bit-banding, NVIC up to 32 external IRQs |
| Mainline | M3, M4 | ARMv7-M | Full Thumb-2, IT blocks, bit-banding, BASEPRI |
| Mainline | M7 | ARMv7-M | 6-stage dual-issue pipeline, ITCM/DTCM, optional L1 caches |
| Baseline | M23 | ARMv8-M baseline + TrustZone | Restricted Thumb-2 (v6-M-like) + security |
| Mainline | M33 | ARMv8-M mainline + TrustZone | Optional DSP + FPU, configurable coprocessor interface |
| Mainline | M35P | ARMv8-M mainline + TrustZone | DSP + enhanced physical/tamper protection features |
| Mainline | M55 | ARMv8-M mainline + TrustZone | Helium (MVE) integer + floating-point vector extension |
| Mainline | M85 | ARMv8-M mainline + TrustZone | Highest performance, Helium, richer cache hierarchy |

- Downward compatibility: ARMv6-M binary code runs unchanged on ARMv7-M and
  ARMv8-M cores.
- Performance is implementation-specific (silicon vendor frequency, bus
  matrix, wait states). Never state cycle counts from the core alone.

## Pipeline (indicative)

- M0/M0+: 3 stages (fetch, decode, execute). M0+ adds a two-cycle-per-instruction
  low-power path and reduced gate count.
- M3/M4: 3 stages with instruction prefetch; most instructions single-cycle,
  branch-with-literal-pool has extra latency.
- M7: 6 stages, superscalar (dual issue up to 2 instructions/cycle);
  predictable branches can be 1 cycle.
- M55/M85: deeper in-order pipelines; M85 with caches approaches the
  throughput of high-end MCUs. Exact stage counts are not architectural.

## Bus organization

- Load/store architecture with Harvard-style core interfaces; the silicon
  vendor's bus matrix unifies them toward memory and peripherals.
- AMBA buses: AHB/APB toward peripherals; M7/M55/M85 add a 64-bit AXI master
  toward the external system.
- TCM (Tightly Coupled Memory, `[M7/M55/M85]`): ITCM/DTCM, single-cycle core
  access guaranteed, outside the cache system. Address mapping is
  vendor-configured (often 0x00000000 ITCM, 0x20000000 DTCM).
- Optional L1 caches on M7/M55/M85 (separate instruction and data), sizes vary.

## Standard ARM-designed system components (integrated by the silicon vendor)

- **NVIC**: Nested Vectored Interrupt Controller (see `07`).
- **SysTick**: 24-bit down-counter, intended as OS tick.
- **SCB**: System Control Block (reset control, system priorities, faults).
- **MPU**: Memory Protection Unit, typically 8 regions (see `06`).
- **DWT/BPU/ETM/ITM/TPIU**: debug and trace (see `13`).
- These blocks live on the **PPB** (Private Peripheral Bus), 0xE0000000+.

## Simplified memory map (details in `06`)

- 0x00000000 Code (flash remapped depending on VTOR/boot pins)
- 0x20000000 SRAM
- 0x40000000 Peripherals
- 0xE0000000 PPB: SCB, NVIC, SysTick, MPU, debug

## Agent watchpoints

- Code written for M3 (32-bit Thumb-2) fails to assemble for M0 with
  "selected processor does not support". Always compile with the right flag
  (`-mcpu=cortex-m0`, `-mcpu=cortex-m4`, ...). See `11` and `15`.
- Bit-banding exists on M3/M4 only — **not** on M0/M0+, M7, or ARMv8-M cores.
  (Some silicon vendors emulate it.)
- M23 executes the ARMv8-M *baseline* instruction set: like ARMv6-M, no
  arbitrary 32-bit arithmetic encodings, no CBZ/CBNZ table-friendly forms,
  restricted compared to M33.
- Vector table contents beyond the architecturally fixed entries are
  vendor-specific; consult the chip's reference manual.

