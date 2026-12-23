# 04 — Thumb/Thumb-2 disassembly analysis

## Objective

Interpret executable machine code and distinguish it from embedded data.
This reference is methodological; instruction semantics belong to
`arm-cortex-m`.

## Establish disassembly parameters

Confirm architecture profile, instruction set, endianness, code address,
Thumb state and disassembler support. Cortex-M executes Thumb instructions.

A function pointer may encode Thumb state in bit zero. Distinguish the
pointer representation from the address used to display instruction bytes.
Do not blindly alter addresses without documenting the conversion.

## Code versus data

Firmware images may interleave instructions with:

- Literal pools.
- Constant and lookup tables.
- Jump tables.
- Strings.
- Compressed data.
- Embedded resources.
- Metadata and headers.

Do not disassemble an entire Flash image as code. Use vector references,
branch targets, function references, alignment and runtime evidence to
identify candidate code ranges.

## Patterns to recognize

Look for:

- Function entry/exit sequences and stack frame setup.
- Register save/restore.
- Conditional branches and loops.
- Direct and indirect calls.
- PC-relative literal loads.
- Table branches and dispatch logic.
- Memory copy/zero loops.
- Bit manipulation and arithmetic.
- MMIO pointer construction and accesses.

Use `arm-cortex-m` to resolve unfamiliar instruction semantics, encodings,
flags and addressing calculations.

## Literal pools and references

Resolve PC-relative references using the exact instruction semantics.
Classify the target as a constant, pointer, peripheral address, function
pointer or table entry only after checking how it is used.

Track cross-references in both directions: the instruction that references
a value and the code/data that consumes it.

## Optimized code

Account for inlining, tail calls, loop unrolling, constant propagation,
register reuse, omitted frame pointers, link-time optimization, merged
functions and compiler-generated veneers.

A familiar prologue is useful evidence but not a universal function
boundary marker.

## Disassembly record

For each important region, record:

- Start/end address and why the range is considered code.
- Architecture/disassembler settings.
- Incoming references.
- Outgoing branches/calls.
- Literal/data references.
- Unresolved instructions or boundaries.
- Confidence.

## Next steps

Use `05-function-reconstruction.md` for function boundaries and
`06-control-flow-analysis.md` for CFG/call graph reconstruction.
