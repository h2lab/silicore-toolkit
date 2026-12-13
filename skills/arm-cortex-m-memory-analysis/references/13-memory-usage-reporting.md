# 13 — Memory usage metrics and reporting

## Objective

Produce memory-usage figures and analysis reports that are measured,
attributable to evidence, and honest about what was not measured.

## Metric definitions

Use these terms precisely; mixing them produces misleading reports:

| Metric | Definition | Source |
|---|---|---|
| Flash footprint | Bytes of NVM occupied by the image(s) | ELF load segments (LMA), `02-elf-and-linker-layout.md` |
| Static RAM | `.data` + `.bss` + no-init reservations | ELF segments + linker map |
| Reserved RAM | Linker-reserved stack/heap space | Linker symbols — a budget, not usage |
| Stack usage | Instantaneous depth and high-water mark, per stack | `05-stack-analysis.md` — label which of the two |
| Heap usage | In-use, free, min-ever-free, largest free block | `06-heap-analysis.md` |
| Total RAM pressure | Static + measured dynamic peaks | Derived; state the composition |
| Headroom | Capacity − pressure, per region | Requires CONFIRMED capacity (`01-memory-map.md`) |

Rules:

- Never report a linker reservation as consumption.
- Never report an instantaneous stack depth as a worst case.
- Never compute headroom against an unconfirmed capacity; report
  "headroom not computable: capacity unconfirmed" instead.
- Per-region accounting: a device with separate SRAM banks or TCMs has
  per-bank headroom; a single total hides bank exhaustion.
- High-water marks are lower bounds on the true worst case; say so.

## Evidence annotation

Every number in the report carries its origin:

- The exact command or computation that produced it
  (`memmap report out.json`, segment sums, watermark scan bounds).
- The target state when measured (stopped where, after how long running,
  which workload).
- Its confidence and validity window (one run? worst of N runs?).

## Toolkit outputs

- `memmap report <output.json>` — exports declarations, context and
  observations; the canonical memory-map artifact to attach.
- `memmap show --brief` — the probable memory-map table for the report
  body.
- `rtos show` / `rtos show task <identifier>` — per-task layout figures.
- `fault_info` and `secscan report <report.json> [--html <output.html>]`
  — diagnostic artifacts when faults or security posture are in scope.

Attach raw JSON artifacts alongside the prose report; they make the
analysis reproducible.

## Report structure

Per the skill's output expectations, a memory analysis report contains:

1. **Target identification** — core, part, signature (`lscpu`),
   firmware identity/hash (with a connected target, the
   `firmware_identity_check` verdict and compared ranges), tool versions.
2. **Memory map** — region table with kind, backing, evidence class,
   confidence, boundary status, aliases
   (`01-memory-map.md` format).
3. **Static layout** — flash/RAM footprint per region, partitioning.
4. **Runtime usage** — stacks (per stack, both metrics), heaps,
   RTOS objects, with headroom where computable.
5. **Access and protection** — observed access results separately from
   decoded protection policy (`08-memory-protection.md`), including the
   CPU-vs-debug-port distinction.
6. **Anomalies** — corruption, inconsistencies, suspicious accesses,
   each with its evidence and alternative explanations.
7. **Confidence and open questions** — unverified assumptions, conflicts
   between evidence classes, what a next session should measure.
8. **Recommended next steps** — concrete, prioritized diagnostics.

## Confidence discipline

Use the standard levels (CONFIRMED / HIGH / MEDIUM / LOW / UNKNOWN) with
the same semantics as the companion skills. Specific to memory analysis:

- Capacity figures: CONFIRMED only from device registers or confirmed
  part documentation.
- Protection: CONFIRMED only when fault behavior was demonstrated;
  configuration decode caps at HIGH.
- Aliases: CONFIRMED only via an approved write-through test; read
  correlation caps at HIGH.
- Worst-case usage: never CONFIRMED from sampling; it is a lower bound.

State limitations explicitly: unmeasured regions, probe stride and read
budget, workload coverage of dynamic measurements.

## Next steps

This is the terminal reference of most workflows. Revisit
`01-memory-map.md` if any reported number rests on an unvalidated
region.
