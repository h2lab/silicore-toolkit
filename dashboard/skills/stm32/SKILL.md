---
name: stm32
description: STM32 peripheral register patterns for evidence-led firmware function identification
---

# STM32 hardware identification

Use the declarative `hardware-rules.json` through the hardware profiler when
available. Treat each match as a static hypothesis about the function's role,
not proof that the peripheral was accessed at runtime.

For device-specific claims, confirm the exact STM32 family and retrieve the
relevant reference-manual or datasheet sections with `knowledge_search` before
interpreting a register sequence. Do not infer a family from a peripheral name
alone. Cite retrieved document identifiers and section identifiers.

Compare ordered register accesses, read/write operations, field candidates,
and related functions. Register access order in a static export does not prove
runtime execution order, and a field candidate does not prove a field-level
access. Distinguish observed facts from role interpretations and unverified
hypotheses. Retain the original function name when a role is uncertain.

## Recognition references

- [Common STM32 peripheral sequences](references/01-peripheral-sequences.md)
- The machine-readable register patterns are in `hardware-rules.json`.
