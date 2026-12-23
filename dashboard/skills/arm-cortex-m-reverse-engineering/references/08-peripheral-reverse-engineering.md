# 08 — Peripheral and MMIO reverse engineering

## Objective

Identify hardware interactions and reconstruct peripheral configuration
and behavior from code, SVD data, device documentation and safe runtime
observations.

## Detect MMIO

Search disassembly for peripheral address constants, base pointer setup,
pointer arithmetic, byte/halfword/word accesses, read-modify-write
sequences, bit operations, polling loops and interrupt-driven accesses.

Confirm that a candidate address belongs to the peripheral address space
using the memory map and device-specific evidence.

## Correlate with CMSIS-SVD

When an SVD is available:

1. Match the address to a peripheral and register.
2. Check register offsets and field definitions.
3. Compare access width and read/write direction.
4. Check documented side effects and access restrictions.
5. Correlate accesses with initialization and interrupt code.
6. Verify that the SVD matches the exact device/revision where possible.

An SVD may be incomplete, inaccurate or intended for a related device.
Treat it as evidence, not infallible truth.

### Dashboard firmware correlation and suggestions

From the dashboard's manual command input, after importing and analyzing an
image:

```text
firmware correlate IMAGE_ID RESULT_FILE SVD_FILE [--include-indirect]
firmware suggest IMAGE_ID RESULT_FILE SVD_FILE FUNCTION_ADDRESS [--include-indirect]
```

`RESULT_FILE` is inside the selected image's `analysis/` directory, for example
`ghidra-v1.json`. The SVD path refers to the dashboard host. Correlation is
local, uses provider-resolved references and requires neither Ghidra nor a
connected target. Unmatched references and ambiguous SVD mappings remain
evidence to investigate, not proof of actual accesses. Field candidates do
not identify which bits a particular instruction accessed.
The optional flag includes a previously saved indirect scan and its call and
snapshot provenance. Missing or stale scans are errors. Reconstructed
observations may duplicate direct references and do not prove execution.

The suggestion command requires an enabled LLM, `--llm-skills`,
`--knowledge-url`, and a connection to pyGdbServer. It sends the selected
function's static evidence, known callers and control flow to the configured
provider. It does not rename the function or modify Ghidra. A model may use
skills and retrieve documentation; verify which sources were actually
retrieved, cite them accurately and report uncertainty. Static call and CFG
edges may be incomplete, and list order is not a proven runtime sequence.
Do not guess a device family from generic register names. If the evidence
exceeds the agent prompt limit, the command reports an error instead of
sending a partial profile.

## Initialization sequence

Reconstruct, where present:

- Peripheral clock enable.
- Reset release.
- Pin multiplexing and GPIO setup.
- Mode and timing configuration.
- DMA setup.
- Interrupt configuration.
- Status flag clearing.
- Peripheral enable.

Use code order and dependencies to infer sequencing. Do not assume a
generic vendor HAL initialization sequence.

## Common peripheral families

Investigate only those supported by the actual target: GPIO, UART, SPI,
I2C, timers, PWM, ADC, DAC, DMA, USB, Ethernet, CAN, watchdog, external
memory controllers and cryptographic accelerators.

## Register side effects

Check for read-to-clear, write-one-to-clear, write-only, FIFO-backed,
reserved and other special registers before runtime access. A read may
consume data or clear status. Prefer static analysis if a live read
could alter state.

## Missing SVD

If no reliable SVD exists:

- Identify candidate base addresses.
- Compare with authoritative device documentation.
- Analyze access widths, masks and sequencing.
- Correlate with pin configuration and IRQs.
- Compare firmware versions where available.
- Use controlled observations only when safe.

Keep inferred register names provisional. Never fabricate a register map.

## Peripheral inventory

| Peripheral | Base/registers | Functions | IRQ/DMA | Evidence | Confidence |
|---|---|---|---|---|---|

## Deliverables

Produce an address-to-register access map, initialization sequence,
associated handlers and data buffers, plus uncertainty and side-effect
warnings.
