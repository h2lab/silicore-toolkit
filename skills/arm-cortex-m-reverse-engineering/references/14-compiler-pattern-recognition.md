# 14 — Compiler pattern recognition

## Objective

Recognize compiler- and linker-generated code that can obscure source
structure and function boundaries.

## Runtime initialization

Look for data copy, BSS clearing, constructor invocation, runtime setup,
library initialization and stack/heap support. Correlate with linker
symbols and startup code rather than assuming a standard sequence.

## Common library routines

Potential routines include memcpy, memmove, memset, strcmp, strlen,
integer conversion, division helpers, floating-point helpers and atomic
operations. Optimized or inlined implementations may not retain names
or recognizable signatures.

## Optimization effects

Account for:

- Inlining and partial inlining.
- Tail calls.
- Dead-code elimination.
- Constant propagation.
- Strength reduction.
- Loop unrolling.
- Register allocation and reuse.
- Omitted frame pointers.
- Link-time optimization.
- Identical code folding and merged functions.

## Arithmetic patterns

Recognize multiplication by constants, shift-based division,
fixed-point arithmetic, bit masks, saturating operations and DSP
instructions. Confirm instruction semantics with `arm-cortex-m`.

## Linker artifacts

Investigate veneers, literal pools, alignment padding, linker-generated
stubs, unwind metadata, interworking sequences and position-independent
code. Do not mistake padding or literal data for instructions.

## Toolchain attribution

Use ELF producer metadata, build attributes, runtime-library signatures
and multiple code patterns. Report a candidate toolchain with confidence;
do not infer an exact compiler/version from one prologue.

## Practical method

1. Identify metadata and debug producer strings.
2. Find likely runtime helpers.
3. Compare repeated code patterns.
4. Separate linker artifacts from application logic.
5. Revisit function boundaries after identifying inlining or tail calls.
6. Record alternative explanations.
