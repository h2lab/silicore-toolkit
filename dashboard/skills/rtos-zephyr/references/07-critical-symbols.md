# Critical Symbols by Analysis Topic

All symbols live in the single `zephyr/zephyr.elf`. Structure decoding
needs its DWARF debug info; several kernel objects are `static` but the
key entry points below are global.

## Kernel state and thread inventory

| Symbol | Kind | Use |
|--------|------|-----|
| `_kernel` | `struct z_kernel` | per-CPU current/idle/nested/irq_stack, ready-queue cache |
| `_kernel.threads` | `struct k_thread *` | exhaustive registry head (`CONFIG_THREAD_MONITOR`) |
| `z_main_thread`, `z_idle_threads` | `struct k_thread` | system threads |
| `struct k_thread`, `struct _thread_base` | types (DWARF) | decode threads without hardcoding offsets |
| `_kernel_thread_info_offsets`, `_kernel_openocd_offsets` | `const size_t[]` | exported field offsets for debuggers (`CONFIG_DEBUG_THREAD_INFO`, `subsys/debug/thread_info.c`) |

## Scheduling and context switch

| Symbol | Use |
|--------|-----|
| `z_arm_pendsv` | the context switch; breakpoint at entry observes current → `ready_q.cache` |
| `_kernel.ready_q.cache` | next thread to run (non-SMP) |
| `z_thread_mark_switched_in` / `_out` | switch hooks (`CONFIG_INSTRUMENT_THREAD_SWITCHING`) |
| `k_sched_lock`, `k_sched_unlock` | scheduler-lock observation points |
| `idle` | idle-thread entry (`kernel/idle.c`) |

## Thread lifecycle

| Symbol | Use |
|--------|-----|
| `z_thread_entry` | universal thread trampoline (initial PC of every thread) |
| `k_thread_create`, `k_thread_abort`, `k_thread_suspend`, `k_thread_resume` | lifecycle breakpoints |
| `z_thread_monitor_exit` | thread removal from the registry |
| `_static_thread_data` records | build-time thread declarations (iterable section) |

## Boot and initialization

| Symbol | Use |
|--------|-----|
| `z_arm_reset` (`__start`) | reset entry |
| `z_prep_c` | pre-kernel C init |
| `z_cstart` | kernel bring-up |
| `bg_thread_main` | main-thread body: init levels, static threads, `main()` |
| `main` | application entry (weak default exists) |
| `_vector_table` | vector table |

## Synchronization

| Symbol | Use |
|--------|-----|
| `k_sem_take`/`k_sem_give`, `k_mutex_lock`/`k_mutex_unlock`, `k_event_post`/`k_event_wait` | API breakpoints |
| `struct k_sem`, `struct k_mutex`, `struct k_event`, `_wait_q_t` | types (DWARF) for object decoding |
| application `K_*_DEFINE` object symbols | locate instances by name |

## Faults and panics

| Symbol | Use |
|--------|-----|
| `z_fatal_error` | all fatal paths funnel here (`reason`, `esf` args) |
| `k_sys_fatal_error_handler` | weak policy hook; break here to catch panics before reset |
| `z_arm_fault` | Cortex-M fault decode entry |
| `k_panic`, `k_oops` | application-triggered fatal paths (`z_except_reason` → `ARCH_EXCEPT` SVC) |
| `z_interrupt_stacks` | ISR stack bounds for MSP-side analysis |

## Stacks and memory

| Symbol | Use |
|--------|-----|
| `k_thread.stack_info` | per-thread writable stack bounds (`CONFIG_THREAD_STACK_INFO`) |
| `z_main_stack`, `z_idle_stacks`, `z_interrupt_stacks` | system stack objects (`static` in `kernel/init.c`: need DWARF, not just the export table) |
| `STACK_SENTINEL` = `0xF0F0F0F0` | value at stack bottom (`CONFIG_STACK_SENTINEL`) |
| `0xAA` fill | `CONFIG_INIT_STACKS` watermark paint |
| `zephyr.map` (artifact) | authoritative placement, not a symbol |

## Quick GDB probes

```gdb
# Who is scheduled on CPU 0? In an ISR?
p _kernel.cpus[0].current
p _kernel.cpus[0].current->name            # CONFIG_THREAD_NAME
p _kernel.cpus[0].nested

# Walk the full registry (CONFIG_THREAD_MONITOR)
set $t = _kernel.threads
while $t
  printf "%p prio=%d state=0x%02x %s\n", $t, $t->base.prio, \
         $t->base.thread_state, $t->name
  set $t = $t->next_thread
end

# One thread's stack usage (CONFIG_THREAD_STACK_INFO)
p/x $t->stack_info
p (($t->stack_info.start + $t->stack_info.size - $t->stack_info.delta) \
   - $t->callee_saved.psp)

# What is a thread pending on?
p/x $t->base.thread_state
p $t->base.pended_on

# Semaphore state and first waiter (CONFIG_WAITQ_SIMPLE)
p my_sem
p my_sem.wait_q.waitq.head

# Next scheduler decision
p _kernel.ready_q.cache
```

The registry walk above mutates no state but assumes an uncorrupted list;
bound it manually if corruption is suspected.
