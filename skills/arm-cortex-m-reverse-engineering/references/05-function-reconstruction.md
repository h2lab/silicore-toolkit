# 05 — Function reconstruction

## Objective

Recover likely function boundaries, calling relationships, arguments,
return values and side effects when symbols are missing or incomplete.

## Candidate discovery

Sources of function candidates include:

- Reset and exception vectors.
- Direct BL references.
- Indirect BLX references.
- Function pointer tables.
- Branch targets with independent entry evidence.
- ELF symbols and unwind information.
- Runtime PCs and breakpoints.
- Known library entry points.

A branch target is not automatically a function entry. It may be a basic
block, shared tail, veneer or jump-table destination.

## Boundaries

Combine multiple indicators:

- Call references.
- Return behavior.
- Stack frame construction.
- Register save/restore.
- Control-flow connectivity.
- Alignment/padding.
- Symbol/debug information.
- Unwind metadata.

Recognize leaf functions, non-leaf functions, tail-call optimized
functions, interrupt handlers, naked functions, inlined routines and
compiler helpers.

## Arguments and return values

Use AAPCS as a hypothesis framework. Inspect argument registers, stack
arguments, return registers, callee-saved registers, pointer dereferences
and transformations. Consult `arm-cortex-m` for precise ABI rules,
including floating-point calling conventions where relevant.

Do not infer a source-level prototype from register usage alone.
Consider optimization, inlining and nonstandard calling conventions.

## Semantic interpretation

For each function, record:

- Address range and boundary confidence.
- Provisional name.
- Inputs and outputs.
- Memory reads/writes.
- MMIO accesses.
- Called functions.
- State changes.
- Error/return paths.
- Runtime observations.
- Confidence and alternative interpretations.

Use neutral names such as `FUN_08001234` until semantics are supported.
A name such as `uart_receive_candidate` is preferable to a definitive
name when evidence remains incomplete.

## Function inventory

| Address | Candidate name | Purpose | Callers/callees | Evidence | Confidence |
|---|---|---|---|---|---|

## Validation

Where safe, set a breakpoint at the candidate entry, inspect arguments
and follow the function to its exit. Compare actual side effects with
the static hypothesis. Obtain approval before resuming a target when
execution could affect external hardware or persistent state.

Continue with `06-control-flow-analysis.md` and
`07-data-structure-reconstruction.md`.
