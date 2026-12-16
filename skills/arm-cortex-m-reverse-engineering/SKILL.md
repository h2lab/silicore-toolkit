---
name: arm-cortex-m-reverse-engineering
description: >
  Systematic reverse engineering, forensic investigation and authorized
  security assessment of existing ARM Cortex-M firmware. Covers firmware
  reconnaissance, memory mapping, startup and vector tables, Thumb
  disassembly, function and control-flow reconstruction, data structures,
  peripheral analysis, GDB-based dynamic investigation, faults, RTOS,
  protocols, compiler patterns and reporting. Use when investigating an
  existing firmware image, ELF or raw binary, undocumented embedded system,
  or connected Cortex-M target.
---

# ARM Cortex-M Firmware Reverse Engineering

## Purpose

Reconstruct the software architecture and runtime behavior of existing
ARM Cortex-M firmware when source code, symbols, documentation or hardware
specifications are incomplete or unavailable.

Inputs may include ELF/AXF, BIN, HEX, UF2, Flash/SRAM dumps, disassembly,
GDB sessions, runtime observations, CMSIS-SVD descriptions, map files,
debug information and manufacturer documentation.

The objective is to determine, as far as evidence permits:

- What the firmware does.
- How its software is organized.
- How functions and tasks interact.
- How it communicates with hardware.
- How it behaves at runtime.
- Which security mechanisms it implements.
- What remains unknown.

## Companion skills

This skill describes *how to investigate existing firmware*.
The [arm-cortex-m](../arm-cortex-m/SKILL.md) skill is the architectural
reference for:

- Cortex-M profiles and core registers.
- Thumb/Thumb-2 instruction semantics and encoding.
- Addressing modes and AAPCS.
- Exceptions, interrupts and EXC_RETURN.
- FPU, DSP, MPU and TrustZone architecture.
- GNU assembler and compiler conventions.

Consult `arm-cortex-m` when architectural semantics are needed. Do not
duplicate its instruction or register reference material here.

For detailed memory maps, ELF placement, stack and heap usage, protection,
or memory-corruption diagnostics, use
[arm-cortex-m-memory-analysis](../arm-cortex-m-memory-analysis/SKILL.md).

## Investigation principles

1. **Evidence before assumptions.** Common startup, RTOS and peripheral
   patterns are hypotheses, not proof.
2. **Separate facts from hypotheses.** Label findings CONFIRMED, HIGH,
   MEDIUM, LOW or UNKNOWN and explain the evidence.
3. **Preserve the target.** Prefer read-only inspection. Do not reset,
   resume, program or erase a target without understanding the consequences
   and obtaining approval when the action may be disruptive.
4. **Use the least invasive observation.** Static analysis often precedes
   runtime experiments.
5. **Reproduce the investigation.** Record firmware identity/hash, target,
   tools and versions, commands, addresses, observations and modifications.
6. **Do not invent capabilities.** Discover installed tools and actual
   silicore-toolkit commands from their help or documentation.
7. **Protect sensitive data.** Avoid reproducing recovered credentials or
   keys in reports and logs.

## Confidence levels

- **CONFIRMED** — directly supported by executable code, runtime evidence
  or authoritative device documentation.
- **HIGH** — supported by multiple independent observations.
- **MEDIUM** — supported by a recognizable pattern or partial evidence.
- **LOW** — plausible but insufficiently validated.
- **UNKNOWN** — insufficient evidence.

An inferred function name, peripheral, structure or algorithm must not be
presented as confirmed without adequate supporting evidence.

## Select the investigation path

- Firmware file available: begin with file/ELF reconnaissance and memory
  layout.
- Connected target only: identify the target and debug state, then perform
  safe memory discovery.
- Firmware and target available: correlate static and dynamic evidence.
- Partial evidence only: state what can and cannot be inferred, then
  identify the next useful observation.

## Reference routing

Load only the references needed for the current task.

| Reference | Use when |
|---|---|
| `01-firmware-reconnaissance.md` | Identifying files, MCU, toolchain or software components |
| `02-firmware-memory-layout.md` | Mapping Flash, RAM, sections and memory regions |
| `03-vector-table-and-startup.md` | Finding reset code, vectors, boot flow and initialization |
| `04-thumb-disassembly-analysis.md` | Interpreting machine code and distinguishing code from data |
| `05-function-reconstruction.md` | Recovering function boundaries, arguments and semantics |
| `06-control-flow-analysis.md` | Building call graphs, CFGs and state machines |
| `07-data-structure-reconstruction.md` | Inferring variables, structures, arrays and buffers |
| `08-peripheral-reverse-engineering.md` | Understanding MMIO, SVD and peripheral initialization |
| `09-dynamic-analysis-with-gdb.md` | Validating hypotheses on a live target |
| `10-interrupt-and-fault-analysis.md` | Reconstructing IRQs, exception context and crashes |
| `11-rtos-reverse-engineering.md` | Identifying tasks, scheduler and IPC |
| `12-firmware-security-analysis.md` | Authorized security architecture and weakness assessment |
| `13-crypto-and-protocol-identification.md` | Identifying framing, protocol handlers and cryptographic code |
| `14-compiler-pattern-recognition.md` | Understanding compiler-generated and optimized code |
| `15-analysis-workflows.md` | End-to-end investigation procedures |
| `16-reporting-and-confidence.md` | Producing evidence-based, reproducible reports |

## silicore-toolkit integration

Use silicore-toolkit as the primary runtime inspection interface when it is
available and appropriate. Potential capabilities include target/core
identification, debug-port inspection, memory discovery, fault analysis,
CMSIS-SVD peripheral inspection, profiling, RTOS inspection, GDB
integration and JSON-RPC automation.

Before using a toolkit command:

1. Determine the installed version and available features.
2. Inspect command help or the installed documentation.
3. Confirm the command's actual syntax and arguments.
4. Determine whether it is read-only or may affect the target.
5. Use native toolkit capabilities instead of redundant scripts where
   practical.

Never invent a toolkit command, option or feature. Optional disassembly
support must be checked for installation and must not be mistaken for
complete decompilation or automatic function reconstruction.

The dashboard also provides manual `firmware` commands for local image import,
optional headless Ghidra analysis, function browsing, SVD correlation and
suggest-only LLM interpretation. See `references/15-analysis-workflows.md`
and `references/08-peripheral-reverse-engineering.md` for current syntax and
limitations. These are dashboard commands, not agent tool names: use them
only through the dashboard manual command input, or ask the operator to run
them if that input is unavailable. The separate `firmware_dump_candidates` and
`firmware_dump_region` agent tools can request an explicitly approved Flash
acquisition; they return metadata rather than firmware bytes. `firmware_list`
lists local images. When an analysis provider is enabled, `firmware_analyze`,
`firmware_functions` and `firmware_decompile` let the agent inspect them.
`firmware_hardware_evidence` exposes static references and SVD-correlated
peripheral candidates. For a BIN image or dump, `firmware_resolve_indirect`
adds a bounded scan; inspect its `indirect_matches`, `indirect_references`
and `indirect_failures` evidence views and their coverage/limit information.
Set `include_indirect` on standard evidence views to combine these candidates
with provider references in per-function profiles.
Analysis and disclosure of firmware evidence require approval. Reconstructed
addresses assume snapshot values and call arguments; correlation is not proof
of execution or of SVD/device compatibility.

## Tool selection

Use only tools that are available and useful. Possible tools include GDB,
silicore-toolkit, `arm-none-eabi-objdump`, `readelf`, `nm`, `objcopy`,
`strings`, `file`, pyelftools, Capstone, Ghidra, IDA, radare2, QEMU and
CMSIS-SVD descriptions. Check availability before relying on them.

## Safety and target preservation

A memory-mapped peripheral read can have side effects. Registers may be
read-to-clear, FIFO-backed, write-only or otherwise stateful. Check
documentation before runtime access.

Resuming execution may activate motors, transmit data, trigger DMA,
modify persistent state, service or expire watchdogs, or affect external
equipment. Obtain approval before potentially disruptive operations.
Do not program or erase production firmware without explicit authorization.

## Expected investigation output

For significant investigations, produce:

1. Target and input identification.
2. Memory map with evidence and confidence.
3. Vector table and startup analysis where applicable.
4. Function inventory and call relationships.
5. Peripheral and interrupt map.
6. RTOS/task model where applicable.
7. Security observations where in scope.
8. Unresolved questions and next observations.
9. Reproducible commands and target modifications.

Use `16-reporting-and-confidence.md` for the report structure.

## End-to-end workflow

1. Identify inputs, target and constraints.
2. Decide whether the investigation is static, dynamic or hybrid.
3. Identify architecture and firmware format.
4. Reconstruct the memory layout.
5. Locate vectors and startup code.
6. Identify executable regions and candidate functions.
7. Reconstruct control flow and data structures.
8. Identify peripheral and interrupt interactions.
9. Identify RTOS and protocol components where relevant.
10. Validate hypotheses using safe runtime observations.
11. Assess security mechanisms when authorized and in scope.
12. Document findings, confidence, limitations and next steps.

Not every investigation requires every step. Explicitly mark irrelevant,
unavailable or unverified items rather than filling gaps with assumptions.
