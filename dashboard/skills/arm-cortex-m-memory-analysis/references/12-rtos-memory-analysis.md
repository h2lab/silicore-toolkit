# 12 — RTOS memory analysis

## Objective

Analyze memory organization under an RTOS: kernel objects, per-task
stacks, heaps and pools, and the isolation actually enforced between
tasks.

RTOS structural reverse engineering (identifying the kernel, TCB layout
recovery) is covered by `arm-cortex-m-reverse-engineering`
`11-rtos-reverse-engineering.md`. This reference assumes the RTOS is
identified and focuses on memory assessment. For kernels with a
dedicated skill (`rtos-camelot`, `rtos-zephyr`), use that skill's memory
and stack references for structure-level facts.

## Toolkit workflow

Prefer the toolkit's RTOS support over manual structure walks:

1. `rtos list` — list supported RTOS implementations.
2. `rtos select <name>` — select the RTOS for the session.
3. `rtos load-project --from <path>` — load project symbols and task
   metadata.
4. `rtos show` — kernel and task memory layout and metadata.
5. `rtos show task <identifier>` — a task's live context and saved
   stack.
6. `rtos show threads` — thread enumeration on the stopped target.
7. `rtos show object <type> <hex-address>` — synchronization-object
   state and waiter evidence.

Fall back to manual symbolic inspection only for RTOS features the
toolkit does not model, and record that the fallback was manual.

## RTOS memory inventory

Build a complete inventory; "task stacks" alone is not an RTOS memory
model:

| Category | Items to locate |
|---|---|
| Kernel static state | ready lists, scheduler state, tick counters |
| TCBs | static or allocated; which heap/pool they came from |
| Task stacks | base, size, allocation origin (static array, kernel heap, user-provided) |
| Kernel heap(s) | RTOS-specific allocators (`06-heap-analysis.md`), separate from libc heap |
| IPC objects | queues and their storage buffers, semaphores, mutexes, event groups |
| ISR/kernel stack | MSP stack, used by the kernel and all ISRs |
| Idle/timer task stacks | commonly undersized defaults |

## Per-task stack assessment

Apply `05-stack-analysis.md` per task, with RTOS specifics:

- A ready-but-not-running task's SP is saved in its TCB, and its stack
  additionally holds the context-switch frame (kernel-pushed registers
  on top of the hardware frame). Account for that overhead in margins.
- High-water marks are reliable only where the RTOS paints stacks
  (FreeRTOS `configCHECK_FOR_STACK_OVERFLOW`/`uxTaskGetStackHighWaterMark`
  machinery, or equivalent). Verify painting is enabled in this build.
- RTOS software overflow checks (pattern at stack end, SP check at
  context switch) detect overflow *at the next switch*, after the damage;
  a task can overflow and corrupt neighbors between checks.
- The running task's stack must be measured from live SP/PSP, not the
  stale TCB field.

Record per task: stack bounds, current depth, high-water (if painted),
margin, and what sits adjacent below the stack.

## Isolation assessment

Determine what actually separates tasks — often nothing:

1. Does the port use the MPU at all (MPU-enabled RTOS port, per-task
   region tables in the TCB)?
2. Do tasks run unprivileged, or does everything run privileged
   (making MPU task regions largely cosmetic)?
3. Are MPU regions reprogrammed at context switch? Decode a sample of
   per-task region sets (`08-memory-protection.md`).
4. Are stack guard regions configured, or does "overflow checking" rely
   only on software patterns?
5. Shared memory: which buffers are reachable from multiple tasks, and
   is that by design (queues) or by accident (global scope)?

Report isolation as the derived access matrix per task, with the usual
configuration-vs-verified distinction.

## RTOS-specific memory failure patterns

- Queue storage overrun when item size × length was miscomputed.
- TCB or stack allocated from an exhausted kernel heap: creation returns
  an error the firmware ignores, later dereferencing null.
- Stack sized for the task function but not for ISR-free designs where
  deep library calls (printf, crypto) run on the task stack.
- Priority-inversion workarounds (direct register pokes) bypassing the
  object model, visible as corruption of kernel objects.
- Idle-task hook doing real work on the minimal idle stack.

## Next steps

Load `05-stack-analysis.md` for stack mechanics, `06-heap-analysis.md`
for kernel heaps, or `08-memory-protection.md` for MPU-based isolation
decoding.
