# 15 — End-to-end analysis workflows

Choose a workflow based on available evidence. Adapt it rather than
blindly executing every step. Check tool availability and target safety.

## Dashboard firmware commands

These are entered in the dashboard's manual command input, not called as
agent tools. Inspect `firmware help` for the installed version.

```text
firmware import FILE [--address ADDRESS]
firmware list
firmware analyze IMAGE_ID
firmware resolve-indirect IMAGE_ID
firmware functions IMAGE_ID [FILTER]
firmware decompile IMAGE_ID ADDRESS
firmware correlate IMAGE_ID RESULT_FILE SVD_FILE [--include-indirect]
firmware suggest IMAGE_ID RESULT_FILE SVD_FILE FUNCTION_ADDRESS [--include-indirect]
```

Import accepts ELF or BIN; BIN requires `--address`. Analysis and
decompilation require the optional `--enable-ghidra` integration and use
PyGhidra headlessly, without opening Ghidra's graphical interface. The
correlation and suggestion commands are described in
`08-peripheral-reverse-engineering.md`.

With a stopped target, `firmware candidates` checks server-declared Flash
ranges and `firmware dump REGION_INDEX` explicitly acquires a selected
qualified region; review the reported evidence first. A qualified range is
not proof that every byte is readable, and unreadable blocks are recorded.
For supported little-endian Cortex-M dumps, Ghidra selects a Thumb-default
language from the recorded GDB and context-bound probe metadata; unavailable
or conflicting metadata must not be guessed. The dashboard's **Send dump to
agent** selector contains separate temporary `capture-thumb` snapshots, not
the persistent images listed by `firmware list`.
Import, analysis and correlation can be done without a target connection;
suggestions currently require a pyGdbServer connection for the agent context.

The agent tools `firmware_dump_candidates` and `firmware_dump_region` offer
the same acquisition path without a project. Each requires auditor approval;
use the exact token, index, address and length from the qualified candidate.
The image stays in the local firmware workspace, and the model receives only
its ID, status and unreadable-block details. With Ghidra enabled, use
`firmware_list` to select an image, `firmware_analyze` to analyze it, and
`firmware_functions` or `firmware_decompile` to inspect it. Analysis and each
disclosure of function information require separate approval. Ghidra uses the
captured architecture metadata when sufficient; do not invent a language ID
when inference fails. A plausible initial Cortex-M vector table can seed the
reset handler, but a relocated table, partial dump or bootloader may leave it
undetected. A timed-out or cancelled analysis can continue modifying its native
project.
Use `firmware_hardware_evidence` with `peripherals`, `matches` and `unmatched`
views to correlate the saved result with the SVD loaded in GDB. Each page
requires approval: pass its `snapshot` with `next_offset` to continue, and
restart if the evidence changes. A firmware input digest mismatch blocks
evidence: inspect the image and regenerate the analysis before proceeding.
Matching digests do not prove the image is running on the target. When no SVD
is loaded, use `references` for
raw static addresses and consult relevant skills and RAG documentation rather
than guessing a device family. Treat mappings and field candidates as
hypotheses about static references, not proof of runtime usage; verify that the
SVD describes the analyzed device.

For BIN images and dumps, use `firmware_resolve_indirect` after
`firmware_analyze`, then request `firmware_hardware_evidence` with
`indirect_matches` to include reconstructed accesses in the investigation.
Use `indirect_references` without an SVD and `indirect_failures` to inspect
decompilation failures. Paginate every view using its own snapshot token.
For combined function profiles, set `include_indirect` on a standard evidence
view, or use `--include-indirect` on the manual correlate/suggest commands.
The saved indirect result must match the selected analysis. These options
can disclose snapshot values and inferred arguments to the model.
Record the scan coverage, unresolved-expression count and truncation reason:
unsupported operations, unknown arguments and indirect calls are not guessed.
The reported caller, argument values, snapshot reads and return calls explain
the reconstruction, but do not prove reachability, runtime values or
execution. Mapping confidence applies only to the SVD address match. An absent
peripheral must not be interpreted as proof of non-use. Multiple records may
describe the same instruction under different call contexts or overlapping
register declarations.

## A. Unknown raw firmware image

1. Identify format, size and hash.
2. Establish candidate architecture and base address.
3. Search for vector table candidates.
4. Validate initial SP and reset handler.
5. Build a provisional memory map.
6. Identify executable regions.
7. Disassemble selected code ranges.
8. Reconstruct startup.
9. Identify function and peripheral candidates.
10. Record confidence and unresolved regions.

Deliver: metadata, memory map, vector table, startup sequence and
initial function inventory.

## B. Stripped ELF

1. Inspect ELF headers, segments and architecture attributes.
2. Extract strings, constants and executable ranges.
3. Identify entry point and runtime initialization.
4. Recover function candidates and call relationships.
5. Infer data structures.
6. Identify MMIO and software components.
7. Assign provisional semantic names.

Deliver: function inventory, call graph, memory map, structure hypotheses
and component identification.

## C. Connected target, no firmware image

1. Identify target and debug capabilities.
2. Record current run/halt/fault state.
3. Collect core registers without resetting.
4. Use safe memory discovery.
5. Locate vector table candidates.
6. Inspect startup/application code.
7. Identify peripheral references.
8. Use breakpoints/watchpoints only when justified and safe.
9. Reconstruct behavior incrementally.

Deliver: target identity, memory map, candidate entry point, runtime state
and initial software model.

## D. Crash/fault investigation

1. Preserve fault state.
2. Collect core and SCB fault registers.
3. Reconstruct the exception frame.
4. Recover stacked PC/LR where valid.
5. Disassemble the faulting instruction.
6. Map the accessed address.
7. Reconstruct caller and relevant state.
8. Consider stack corruption, invalid pointers, access permissions,
   bus faults, alignment and peripheral side effects.
9. Record root-cause confidence and alternatives.

Deliver: fault context, relevant code, probable cause and next steps.

## E. Peripheral reverse engineering

1. Identify candidate MMIO addresses.
2. Correlate with SVD and device documentation.
3. Inspect initialization code.
4. Identify register access sequences and side effects.
5. Find associated IRQ handlers and DMA buffers.
6. Reconstruct configuration order.
7. Validate only with safe runtime observations.

Deliver: peripheral inventory, register access map, initialization
sequence and confidence.

## F. RTOS reconstruction

1. Identify candidate kernel and version.
2. Find scheduler and context-switch code.
3. Identify task structures and entry functions.
4. Recover stacks, states and priorities where possible.
5. Identify IPC objects and synchronization.
6. Reconstruct scheduling relationships.
7. Validate against runtime inspection if supported.

Deliver: task inventory, scheduler model, IPC inventory and limitations.

## G. Authorized security assessment

1. Identify boot chain and image verification.
2. Trace whether verification gates execution.
3. Identify update and recovery mechanisms.
4. Inspect key storage and sensitive-data handling.
5. Identify MPU/SAU/TrustZone boundaries.
6. Inspect debug access restrictions.
7. Document weaknesses with evidence and impact.
8. Recommend remediation and state uncertainty.

Deliver: security architecture, protection inventory, findings and
remediation recommendations.

## Choosing the next observation

Prefer the observation that most reduces uncertainty while introducing
the least risk. Examples:

- Unknown code boundary: inspect incoming branches before dumping more
  memory.
- Suspected function: inspect call sites and ABI usage before naming it.
- Suspected peripheral: correlate SVD and initialization before reading
  live registers.
- Suspected state machine: find all state-variable writes before
  attempting runtime tracing.
- Suspected fault: collect fault registers before resetting.

Every workflow should finish with unresolved questions and a proposed
next step, not an unsupported claim of completeness.
