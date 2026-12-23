# 01 — Firmware reconnaissance

## Objective

Identify the input artifact, likely target architecture, toolchain and
software components before detailed analysis.

## File identification

Determine whether the input is ELF/AXF, raw BIN, Intel HEX, UF2, a memory
dump or a proprietary container. Use available tools such as `file`,
`readelf`, `objdump`, `nm`, `strings` and `pyelftools`, checking their
availability first.

For ELF, inspect:

- Class, endianness and machine architecture.
- Entry point.
- Program and section headers.
- Loadable segments and their addresses.
- Symbol and string tables.
- Debug sections and producer information.
- ARM build attributes and relocations where present.

Keep file offset, ELF virtual address, physical/load address and runtime
address distinct. Do not assume section addresses equal physical Flash
addresses.

## Architecture identification

Determine, where possible:

- Cortex-M family and ARM architecture profile.
- Thumb/Thumb-2 requirements.
- FPU and DSP extensions.
- TrustZone support.
- Endianness and relevant memory attributes.
- MPU and debug/trace capabilities.

Use ELF attributes, target identification and manufacturer documentation
as complementary evidence. A core identification alone does not identify
the exact MCU or its peripheral set.

## Toolchain identification

Look for ELF producer strings, build IDs, debug producer metadata,
runtime-library signatures, compiler helper routines and code-generation
patterns. Candidate toolchains include GNU Arm Embedded, Clang/LLVM,
Arm Compiler and IAR.

Toolchain identification is probabilistic unless metadata or build
artifacts establish it. Use it to guide interpretation of optimization,
runtime initialization and library code, not to force a binary into a
specific compiler model.

## Software component identification

Search for evidence of:

- RTOS kernels and CMSIS-RTOS layers.
- Vendor HALs and SDKs.
- USB, network and storage stacks.
- Bootloaders and update frameworks.
- Cryptographic libraries.
- Filesystems and protocol stacks.

Evidence may include symbols, strings, known constants, structure layouts
and characteristic control-flow patterns. A single string or constant is
not sufficient proof that a component is present.

## Reconnaissance record

Record:

| Field | Value |
|---|---|
| Input filename and format | |
| File size and hash | |
| Architecture/profile | |
| Candidate MCU | |
| Toolchain | |
| RTOS/libraries | |
| Entry point | |
| Debug information available | |
| Confidence and evidence | |

## Next steps

- Load `02-firmware-memory-layout.md` for address mapping.
- Load `03-vector-table-and-startup.md` for boot and initialization.
- Load `14-compiler-pattern-recognition.md` when compiler artifacts
  complicate interpretation.
