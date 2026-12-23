# 07 — Data structure reconstruction

## Objective

Infer variables, structures, arrays, buffers and memory ownership from
machine-code access patterns and runtime evidence.

## Type inference

Use access width, alignment, sign extension, arithmetic, comparisons,
pointer dereferences, indexing and floating-point operations to infer
candidate types.

Possible types include signed/unsigned integers, pointers, function
pointers, enums, bit fields, floating-point values and packed structures.
These remain hypotheses until supported by symbols or independent
evidence.

## Structure inference

Repeated offsets relative to a common base pointer may indicate fields
of a structure. Record:

- Base pointer origin.
- Field offsets and access widths.
- Read/write behavior.
- Candidate type.
- Alignment/padding assumptions.
- Evidence and confidence.

Do not assume compiler layout or packing without checking alignment,
ABI and observed accesses.

## Arrays and tables

Look for indexed access, stride calculations, bounds checks and repeated
element operations. Candidate objects include fixed arrays, ring buffers,
lookup tables, jump tables, descriptors, DMA buffers and protocol frames.

Distinguish a table of pointers from a table of inline structures.

## Stack, heap and pools

Investigate stack frame allocation, stack bounds, heap APIs, custom
allocators, memory pools, static buffers and ownership transfer.

Do not infer stack bounds from a single SP observation. Identify the
relevant task/exception stack and account for nested exceptions and
floating-point context where applicable.

## Runtime validation

When safe, compare memory before and after a function or state transition.
Prefer narrow, targeted captures. Do not read unknown MMIO as if it were
ordinary RAM.

## Example notation

```c
struct candidate {
    uint32_t field_00;
    uint16_t field_04;
    uint16_t field_06;
    uint8_t  field_08;
};
```

This is only an illustrative layout. Every field must be justified by
observed offsets, access widths and behavior.

## Deliverables

Produce a structure/variable table with address or base, offsets, inferred
type, usage, evidence, confidence and unresolved alternatives.
