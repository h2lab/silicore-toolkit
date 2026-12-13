# Thread Model

## `struct k_thread` (include/zephyr/kernel/thread.h)

A thread is a `struct k_thread` (`k_tid_t` is a pointer to it). Threads
live wherever the declarer placed them: static objects from
`K_THREAD_DEFINE`, kernel-owned system threads, or caller-supplied memory
for `k_thread_create`. There is no central TCB array.

Core fields (many others are Kconfig-conditional — use DWARF):

```c
struct k_thread {
    struct _thread_base base;          /* state, priority, queue node   */
    struct _callee_saved callee_saved; /* arch: r4-r11 + psp (Cortex-M) */
    void *init_data;
    _wait_q_t join_queue;              /* k_thread_join() waiters       */
#if CONFIG_EVENTS
    uint32_t events;                   /* wait-for, then received mask  */
    uint32_t event_options;
#endif
#if CONFIG_THREAD_MONITOR
    struct __thread_entry entry;       /* {pEntry, parameter1..3}       */
    struct k_thread *next_thread;      /* registry link                 */
#endif
#if CONFIG_THREAD_NAME
    char name[CONFIG_THREAD_MAX_NAME_LEN];
#endif
#if CONFIG_THREAD_STACK_INFO
    struct _thread_stack_info stack_info;  /* {start, size, delta}      */
#endif
#if CONFIG_USERSPACE
    struct _mem_domain_info mem_domain_info;
    k_thread_stack_t *stack_obj;
    void *syscall_frame;
#endif
#if CONFIG_USE_SWITCH
    int swap_retval;
    void *switch_handle;
#endif
    struct _thread_arch arch;          /* always last                   */
};
```

## `struct _thread_base`

```c
struct _thread_base {
    union {
        sys_dnode_t qnode_dlist;   /* ready/wait queue node (simple)    */
        struct rbnode qnode_rb;    /* (scalable)                        */
    };
    _wait_q_t *pended_on;          /* wait queue this thread pends on   */
    uint16_t user_options;         /* K_ESSENTIAL, K_FP_REGS, K_USER... */
    union {
        struct { int8_t prio; uint8_t sched_locked; };  /* little-endian */
        uint16_t preempt;          /* >= 0x0080 -> non-preemptible      */
    };
    uint8_t thread_state;          /* bitmask, see below                */
    void *swap_data;               /* API-specific wait payload         */
#if CONFIG_SYS_CLOCK_EXISTS
    struct _timeout timeout;       /* timeout-queue node                */
#endif
};
```

`pended_on` is reliable only while the pending state bit is set; on other
threads it is stale. `swap_data` meaning depends on the blocking API.

## Thread states (`include/zephyr/kernel_structs.h`)

`thread_state` is a **bitmask**; combinations (e.g. pending + sleeping
semantics around timed waits) are normal and must be preserved:

| Bit | Name | Meaning |
|----:|------|---------|
| 0 | `_THREAD_DUMMY` | not a real thread (bootstrap/kernel-internal placeholder) |
| 1 | `_THREAD_PENDING` | waiting on a wait queue |
| 2 | `_THREAD_SLEEPING` | sleeping (`k_sleep`) |
| 3 | `_THREAD_DEAD` | terminated |
| 4 | `_THREAD_SUSPENDED` | suspended (`k_thread_suspend`) |
| 5 | `_THREAD_ABORTING` | abort in progress |
| 6 | `_THREAD_SUSPENDING` | suspension in progress |
| 7 | `_THREAD_QUEUED` | present in the ready queue |

A running thread typically has no bits set (it is dequeued while
current). `_THREAD_DEAD` and `_THREAD_DUMMY` threads have no resumable
context.

## Priorities

- Cooperative: `-CONFIG_NUM_COOP_PRIORITIES` .. `-1` (never preempted
  except by ISRs; `K_HIGHEST_THREAD_PRIO = -CONFIG_NUM_COOP_PRIORITIES`).
- Preemptible: `0` .. `CONFIG_NUM_PREEMPT_PRIORITIES - 1`.
- Idle: `K_IDLE_PRIO = K_LOWEST_THREAD_PRIO = CONFIG_NUM_PREEMPT_PRIORITIES`.
- Lower numeric value = higher priority. `base.prio` is a signed `int8_t`.
- The `preempt` union (prio + sched_locked) ≥ `0x0080` means the thread is
  currently non-preemptible (coop priority or locked scheduler).
- With mutex priority inheritance compiled in (`CONFIG_PRIORITY_CEILING <
  CONFIG_NUM_PREEMPT_PRIORITIES`), `prio` may be temporarily boosted;
  `orig_prio` holds the base priority.

## `user_options` bits (include/zephyr/kernel.h)

| Bit | Name | Meaning |
|----:|------|---------|
| 0 | `K_ESSENTIAL` | abort of this thread is a fatal system error |
| 1 | `K_FP_REGS` | uses FP registers (with `CONFIG_FPU_SHARING`) |
| 2 | `K_USER` | user-mode thread (`CONFIG_USERSPACE`) |
| 3 | `K_INHERIT_PERMS` | inherit object permissions (`CONFIG_USERSPACE`) |
| 4 | `K_CALLBACK_STATE` | callback timer state (x86-specific) |

## Thread inventory

With `CONFIG_THREAD_MONITOR=y`, `_kernel.threads` heads a singly linked
list of **all** threads through `k_thread.next_thread`
(`kernel/thread_monitor.c`, guarded by `z_thread_monitor_lock`). This is
the only exhaustive registry. Without it, only `_kernel.cpus[].current`
and `_kernel.cpus[].idle_thread` are discoverable live; the ready queue
holds only runnable threads and must not be presented as an inventory.

System threads always present: `z_main_thread` and
`z_idle_threads[CONFIG_MP_MAX_NUM_CPUS]` (`kernel/init.c`). Subsystems add
more (system work queue `k_sys_work_q`, logging, idle power management),
all visible through the registry.

## Static threads

`K_THREAD_DEFINE(name, stack_size, entry, p1, p2, p3, prio, options,
delay)` emits a `struct _static_thread_data` into an iterable section plus
a `struct k_thread` object named `_k_thread_obj_<name>`; the macro's
`name` becomes a `k_tid_t` pointing at it, and (with `CONFIG_THREAD_NAME`)
the thread's name string. Static init records are build declarations: the
threads start at boot (after their `delay`), but runtime state lives only
in the `k_thread` objects.

Dynamic threads are created with `k_thread_create()` on caller-provided
`k_thread` and stack memory — addresses are stable for the thread's
lifetime but may be reused after `k_thread_abort`/join.

## Entry trampoline and names

Every thread starts at `z_thread_entry(entry, p1, p2, p3)`
(the forged initial PC on Cortex-M, `arch/arm/core/cortex_m/thread.c`),
which calls the user entry and then `k_thread_abort` on return. With
`CONFIG_THREAD_MONITOR`, the original entry pointer and parameters remain
readable in `k_thread.entry`.

Names (`CONFIG_THREAD_NAME=y`) are set at creation
(`K_THREAD_DEFINE`/`k_thread_name_set`), bounded by
`CONFIG_THREAD_MAX_NAME_LEN` (includes the NUL), may be empty and may
collide. Identity is always the `k_thread` address.
