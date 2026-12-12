# 10 — Memory corruption and invalid accesses

## Objective

Characterize unexpected memory content: what was corrupted, when, by
which writer, through which mechanism — with evidence at each step.

Corruption analysis is writer identification. "Memory is wrong" is the
starting observation, never the conclusion.

## Characterize the damage first

Before hunting a culprit, describe the corruption precisely:

| Property | Questions |
|---|---|
| Extent | Single bit, byte, word, run of words, whole region? |
| Pattern | Plausible data (pointer, ASCII, counter)? Fill pattern? Shifted copy of nearby data? |
| Alignment | Word-aligned (CPU store), arbitrary (memcpy/DMA byte traffic)? |
| Location | Relation to adjacent objects: just past a buffer? just below a stack? inside a heap chunk header? |
| Reproducibility | Same address each run? Same offset within a structure? Timing-dependent? |

The pattern often identifies the writer class: stacked-frame values
(LR with Thumb bit, PC-plausible words) below a stack indicate stack
overflow; ASCII indicates a string writer; structured records indicate
a DMA or logging buffer overrun.

## Candidate mechanisms

- Buffer overflow/underflow into an adjacent object (check linker map
  for the actual neighbor).
- Stack overflow descending into data (`05-stack-analysis.md`).
- Heap metadata damage from overflow or use-after-free
  (`06-heap-analysis.md`).
- Dangling pointer to a dead stack frame or freed chunk.
- Wrong-size or wrong-type write through a miscast pointer.
- DMA misconfiguration: wrong address, wrong count, running channel
  writing after buffer reuse (`04-runtime-memory-analysis.md`).
- ISR/thread race on a shared structure (non-atomic read-modify-write).
- Missed initialization rather than corruption
  (`07-memory-initialization.md`) — always eliminate this first.
- Alias window confusion: "corruption" that is the same physical memory
  seen through another window (`03-memory-regions-and-aliases.md`).
- Debugger-induced writes from earlier sessions.
- Genuine hardware (brown-out, overclocking, failing cell) — last
  resort, needs elimination of everything above.

## Writer identification techniques

In order of preference:

1. **Hardware watchpoint** on the corrupted address (`watch -l`), then
   reproduce. DWT comparators are limited (typically 2–4) and match on
   address ranges with alignment constraints; place them precisely.
2. **MPU trap**: with approval, configure a read-only or no-access MPU
   region over the victim; the MemManage fault identifies the writer
   exactly. This modifies target configuration — diagnostic-only
   investigations must get explicit approval.
3. **Snapshot differencing**: capture the region at known-good points,
   bisect the corruption window by moving breakpoints.
4. **Static suspects**: cross-reference which code can reach the victim
   address (symbol-based writes, pointer arithmetic on neighbors,
   DMA destination registers via `svd show`).

A watchpoint that never fires while corruption appears implicates a
non-CPU master (DMA, other core) or a debug-port write.

## Invalid access analysis

For an observed invalid access (faulting or suspicious):

1. Classify the target address against the validated map: unmapped,
   wrong-kind region, misaligned, protected.
2. Recover the faulting instruction and the register values that formed
   the address (`11-memory-fault-diagnostics.md`).
3. Walk the value back: which computation produced the bad address?
   Common roots: null-plus-offset (struct field via null pointer —
   address equals field offset), freed/dead pointer, integer overflow in
   indexing, uninitialized pointer (recognizable fill or stale stack
   value).

Address ranges near zero are a strong null-pointer-dereference
signature, but 0x00000000 is often mapped (boot alias) on Cortex-M —
reads there may *succeed* and hide the bug. Check the map before
assuming a null dereference would have faulted.

## Evidence preservation

- Do not reset, and do not let the firmware run on, before capturing the
  corrupted region, registers and fault state.
- Record exact capture commands and timestamps; corruption analysis is
  worthless if the evidence provenance is unclear.
- Never modify target memory during a diagnostic-only investigation,
  including "test writes" to check writability.

## Next steps

Load `11-memory-fault-diagnostics.md` when the corruption produced a
fault, or `05-stack-analysis.md` / `06-heap-analysis.md` for the
region-specific mechanics.
