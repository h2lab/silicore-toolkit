# 06 — Control-flow analysis

## Objective

Reconstruct how execution moves through functions, basic blocks, indirect
dispatch mechanisms and application state machines.

## Call graph

Identify direct calls, indirect calls, callback registrations, function
pointer tables, driver operation tables and interrupt-to-function paths.

For indirect calls, trace both the table/pointer initialization and the
call site. Keep unresolved targets explicit; do not silently omit them.

## Control-flow graph

For important functions, identify:

- Basic blocks.
- Conditional and unconditional branches.
- Loops and loop exits.
- Error and recovery paths.
- Indirect branches.
- Shared tails and fall-through paths.

A disassembler's automatic CFG is a hypothesis. Validate edges against
instruction boundaries and actual branch semantics.

## Dispatch and function pointers

Search for callback arrays, command tables, state handlers, driver
interfaces, interrupt callbacks and boot entry pointers. Determine
whether table entries are code pointers, data pointers, offsets or
encoded values before interpreting them.

## State machine reconstruction

1. Identify candidate state variables.
2. Find all reads and writes.
3. Identify initialization and reset values.
4. Find transition conditions.
5. Identify state-specific handlers.
6. Build a transition graph.
7. Validate with runtime observations where safe.

Look for protocol state machines, command interpreters, boot state
machines, event loops, retry logic and watchdog service loops.

## Concurrency

When interrupts, DMA or RTOS tasks are involved, a static call graph
does not describe all execution relationships. Add asynchronous edges
for interrupt handlers, callbacks and task wakeups, and mark their
ordering as uncertain unless proven.

## Deliverables

- Call graph for selected subsystems.
- CFGs for important functions.
- Indirect-call target inventory.
- State transition diagram/table.
- Unresolved edges and confidence.

Use `10-interrupt-and-fault-analysis.md` for asynchronous exception
paths and `11-rtos-reverse-engineering.md` for task relationships.
