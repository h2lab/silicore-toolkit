# Synchronization Objects and Timeouts

## Wait queues: `_wait_q_t`

Every blocking kernel object embeds a `_wait_q_t`
(`include/zephyr/kernel_structs.h`), whose layout is a Kconfig choice:

| Option | Layout | Waiter linkage |
|--------|--------|----------------|
| `CONFIG_WAITQ_SIMPLE` | `{ sys_dlist_t waitq; }` | doubly linked circular list through `base.qnode_dlist`, priority-sorted |
| `CONFIG_WAITQ_SCALABLE` | `{ struct _priq_rb waitq; }` | red-black tree through `base.qnode_rb` |

Zephyr 4.1 named the simple option `CONFIG_WAITQ_DUMB`; check the build's
`.config` for which name exists. A pending thread sets `_THREAD_PENDING`
and points `base.pended_on` at the queue. The reverse walk (queue →
waiters) resolves `k_thread` addresses by subtracting the DWARF offset of
`base.qnode_dlist`.

Validity rules when walking a simple wait queue manually:

- Trust it only on a stopped target; the list is mutated under spinlocks.
- Each node must be 32-bit aligned, readable, and its thread must have
  `_THREAD_PENDING` set with `pended_on` pointing back at this queue.
- The list is circular with the queue head as sentinel; a corrupted or
  mid-update list can cycle — bound the walk.
- Queue order is wakeup order policy, not a guarantee of execution order.
- Dummy threads may appear as kernel-internal waiters.

The queue pointer in `pended_on` does **not** identify the containing
object type: `k_sem`, `k_mutex`, `k_event`, `k_queue`, pipes etc. all
embed `_wait_q_t` first or at various offsets. Identify the object from
application symbols, not from the queue address alone.

## Semaphores: `struct k_sem`

```c
struct k_sem {
    _wait_q_t wait_q;
    unsigned int count;
    unsigned int limit;
    /* poll events, obj_core per Kconfig */
};
```

`count <= limit` must hold; `K_SEM_DEFINE(name, initial, limit)` creates
static instances. Waiters block in `k_sem_take`.

## Mutexes: `struct k_mutex`

```c
struct k_mutex {
    _wait_q_t wait_q;
    struct k_thread *owner;      /* NULL = unlocked                   */
    uint32_t lock_count;         /* recursive locks by owner          */
    /* PI fields when Z_MUTEX_PI_ENABLED */
};
```

With priority inheritance compiled in (`CONFIG_PRIORITY_CEILING <
CONFIG_NUM_PREEMPT_PRIORITIES`), the owner may be boosted; the thread side
carries `held_mutexes`, `mutex_pended_on` and `orig_prio`, enabling
ownership-chain reasoning and deadlock-cycle inspection. A consistent
snapshot still proves only the current instant, not wait history.

## Events: `struct k_event` (`CONFIG_EVENTS=y`)

```c
struct k_event {
    _wait_q_t wait_q;
    uint32_t events;             /* currently posted mask             */
    struct k_spinlock lock;
};
```

Each waiter's requested mask and any/all mode live on the **thread**:
`k_thread.events` (dual purpose: wait-for mask, then received mask) and
`k_thread.event_options`.

## Other objects

`k_queue`, `k_msgq`, `k_pipe`, `k_stack`, `k_fifo`/`k_lifo`, `k_poll`,
work queues and `k_timer` follow the same pattern (embedded `_wait_q_t`
or poll events plus object-specific fields). Decode them from DWARF when
needed; nothing replaces checking this build's layout. The toolkit decodes
only `sem`, `mutex` and `event` (see
[08-toolkit-integration.md](08-toolkit-integration.md)).

## Timeouts

Threads in timed waits/sleeps are linked into the system timeout queue
through `base.timeout` (`CONFIG_SYS_CLOCK_EXISTS`). The queue backend is
a Kconfig choice (`CONFIG_TIMEOUT_BACKEND_DLIST`, `_MINHEAP`, `_WHEEL`,
`_BUCKET`) and the stored per-node ticks are **relative deltas or
backend-specific keys, not remaining durations**. Computing "time left"
requires replicating the active backend and the current tick — treat it
as unavailable in ad-hoc analysis and avoid quoting `dticks` as a
duration.

`k_sleep` marks `_THREAD_SLEEPING` without a wait queue: sleeping is not
an object wait. A thread may show pending + timeout (timed `k_sem_take`),
suspended, or combinations — report the decoded bits as-is.

## Snapshot limits

A stopped-target sample proves the instant, not behavior over time:

- No wait history, no priority-inheritance history, no proven deadlock
  (a cycle in `mutex_pended_on`/`owner` at one instant is strong but
  still instantaneous evidence).
- Consistent-looking fields do not prove the object was initialized or
  is still alive (memory may be reused).
- Halting inside a kernel critical section can expose intermediate
  states; re-sample after a resume/stop before concluding corruption.
