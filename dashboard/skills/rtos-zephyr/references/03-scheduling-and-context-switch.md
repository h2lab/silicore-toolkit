# Scheduling and Context Switch

## Global kernel state: `struct z_kernel _kernel`

`include/zephyr/kernel_structs.h`, instance in `kernel/init.c`:

```c
struct z_kernel {
    struct _cpu cpus[CONFIG_MP_MAX_NUM_CPUS];
    struct _ready_q ready_q;          /* unless CPU-pinned-only sched  */
#if CONFIG_THREAD_MONITOR
    struct k_thread *threads;         /* ALL threads, singly linked    */
#endif
    /* PM, usage stats, IPI fields per Kconfig */
};

struct _cpu {
    uint32_t nested;                  /* exception nesting count       */
    char *irq_stack;                  /* top of this CPU's ISR stack   */
    struct k_thread *current;         /* scheduled thread              */
    struct k_thread *idle_thread;
    uint8_t id;
#if CONFIG_FPU_SHARING
    void *fp_ctx;
#endif
    /* ... */
};
```

- `_kernel.cpus[n].current` is the thread the kernel considers scheduled
  on CPU `n`. When `nested > 0` the CPU is actually in Handler mode.
- On non-SMP builds, `_kernel.ready_q.cache` always points at the next
  thread to run — PendSV loads it directly.

## Ready queue backends

Selected by Kconfig choice (`kernel/Kconfig`):

| Option | `ready_q.runq` type | Notes |
|--------|---------------------|-------|
| `CONFIG_SCHED_SIMPLE` | `sys_dlist_t` | sorted dlist, O(N) insert; default for small thread counts |
| `CONFIG_SCHED_SCALABLE` | `struct _priq_rb` | red-black tree, O(log N) |
| `CONFIG_SCHED_MULTIQ` | `struct _priq_mq` | per-priority lists, classic multi-queue |

Threads participate through `base.qnode_dlist`/`qnode_rb` while
`_THREAD_QUEUED` is set. Scheduler decisions happen in `kernel/sched.c`
(`next_up()`, `update_cache()`, protected by `_sched_spinlock`); do not
re-implement its policy — read the resulting `cache`/`current` instead.

Time slicing: `CONFIG_TIMESLICE_SIZE` (ms) rotates equal-priority
preemptible threads at or below `CONFIG_TIMESLICE_PRIORITY`;
`CONFIG_TIMESLICE_PER_THREAD` adds per-thread slices.

## PendSV context switch (Cortex-M, without `CONFIG_USE_SWITCH`)

`z_arm_pendsv` (`arch/arm/core/cortex_m/swap_helper.S`) runs as the
lowest-priority exception when a switch is required:

1. Optionally calls `z_thread_mark_switched_out`
   (`CONFIG_INSTRUMENT_THREAD_SWITCHING`).
2. Loads `_kernel` and the outgoing `current` thread.
3. With `CONFIG_ARM_STORE_EXC_RETURN`, stores the EXC_RETURN low byte in
   the thread's arch `mode` field.
4. Saves R4-R11 and PSP into `k_thread.callee_saved`
   (`v1`..`v8`, `psp` — `include/zephyr/arch/arm/thread.h`).
5. With `CONFIG_FPU_SHARING`, checks EXC_RETURN FType: if the outgoing
   thread used FP, stores S16-S31 into the arch area
   (`preempt_float`) — lazy stacking has already reserved the extended
   frame on the thread stack.
6. Picks the incoming thread from `_kernel.ready_q.cache`, restores its
   `callee_saved`, sets PSP and returns through EXC_RETURN.

Consequences for analysis:

- An **inactive** thread's R4-R11/PSP are in `callee_saved`; its stacked
  hardware frame (r0-r3, r12, lr, pc, xPSR — 8 words) is at the saved
  PSP. EXC_RETURN bit 4 (FType=0) marks an FP-extended frame (adds
  S0-S15, FPSCR: 104-byte frame vs 32); xPSR bit 9 adds a 4-byte
  alignment gap above the frame.
- The **current** thread's `callee_saved` is stale: its real registers
  are in the CPU (newest GDB frame).
- Saved PC/LR from the stacked frame are *evidence* of where the thread
  will resume, not a full backtrace; full unwinding of an inactive chain
  needs the frame chain to be walked explicitly with that thread's DWARF
  CFI and may be incomplete.

Builds with `CONFIG_USE_SWITCH=y` use `arch_switch`/`switch_handle`
instead; the saved-context layout differs — do not apply the PendSV
layout to such builds.

## Observing scheduling

- Break at the **entry** of `z_arm_pendsv`: `_kernel.cpus[0].current` is
  the outgoing thread; `_kernel.ready_q.cache` is the candidate the
  switch will load. The stop happens *before* the switch, so outgoing
  context may not be saved yet.
- Interrupts can change the candidate between observation and the actual
  resume; an observation is not proof the candidate ran.
- `CONFIG_INSTRUMENT_THREAD_SWITCHING` provides
  `z_thread_mark_switched_in/out` as alternative hook points.
- `k_sched_lock`/`sched_locked` and ISR activity explain "ready but not
  running" situations.

## Idle and power management

Idle threads run `idle()` (`kernel/idle.c`), which may enter low-power
states (`CONFIG_PM`). A target halted in idle commonly sits in a WFI/WFE
sequence; debug access during sleep states depends on the SoC's debug
power domains (see `arm-cortex-m` references).
