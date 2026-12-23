# 06 — Heap analysis

## Objective

Identify whether and how the firmware allocates dynamically, locate the
heap, reconstruct allocator state, and assess exhaustion and
fragmentation.

## Identify the allocator first

Allocator internals differ completely; identify before interpreting any
heap memory:

| Allocator | Identification evidence |
|---|---|
| newlib `malloc` (dlmalloc-style) | `_sbrk` implementation, `__malloc_av_` or `__malloc_free_list` symbols |
| newlib-nano | `__malloc_free_list` / `__malloc_sbrk_start` symbols |
| FreeRTOS heap_1–heap_5 | `pvPortMalloc`, `ucHeap`, `xStart`/`pxEnd` symbols |
| Other RTOS pools | byte pools / block pools control structures, kernel-specific symbols |
| Custom pool/arena | project-specific allocation functions, fixed-size block tables |
| None | no allocation symbols; heap symbols absent or unused |

"No heap" is a common and legitimate finding on Cortex-M. Verify by
confirming no allocation routine is referenced, not just that a heap
section is small.

## Locating the heap

- Linker symbols: `__HeapBase`/`__HeapLimit`, `end`/`_end` (sbrk start),
  or an RTOS static array (`ucHeap`).
- `_sbrk`-based heaps often grow from `_end` toward the stack: the
  effective limit is dynamic and collision with the MSP stack is the
  classic failure. Identify the collision detection in `_sbrk` (SP
  comparison) or its absence.
- Static-array heaps (FreeRTOS heap_4) have hard bounds; growth beyond
  them is impossible, exhaustion returns NULL instead.

## Reconstructing allocator state

Only with allocator-specific structure knowledge; never apply one
allocator's chunk layout to another:

1. Read the allocator's control structures symbolically (free list head,
   end-of-heap pointer, byte counters).
2. Walk free lists with strict validation: every node inside heap
   bounds, aligned, sizes plausible, no cycles (bounded iteration).
3. A failed walk is evidence of heap corruption or a wrong allocator
   model — distinguish the two before reporting
   (`10-memory-corruption.md`).
4. FreeRTOS heap_4/heap_5 expose `xFreeBytesRemaining` and
   `xMinimumEverFreeBytesRemaining`: direct exhaustion metrics when the
   symbols are present.

## Exhaustion and fragmentation assessment

Report, with the evidence for each number:

- Total heap size (bounds evidence).
- Currently allocated vs free.
- Minimum-ever free (only if the allocator tracks it).
- Largest free block vs total free: a large gap indicates
  fragmentation — total free memory that cannot satisfy a large request.
- Allocation failure handling: does the firmware check for NULL /
  use a failed-allocation hook? Unchecked `malloc` on a small target is
  a finding in itself.

## Dynamic observation

On a live target, breakpoints on the allocation/free entry points
(with argument and return-value logging) reconstruct allocation traffic
without modifying memory. Keep sessions bounded; allocation-heavy
firmware can make this intrusive in real time (watchdogs,
`12-rtos-memory-analysis.md` timing).

## Heap record

| Property | Value | Evidence | Confidence |
|---|---|---|---|
| Allocator | | | |
| Heap bounds | | | |
| In use / free | | | |
| Min ever free | | | |
| Largest free block | | | |
| Failure handling | | | |

## Next steps

Load `10-memory-corruption.md` for suspected heap corruption, or
`13-memory-usage-reporting.md` to integrate heap metrics into the
usage report.
