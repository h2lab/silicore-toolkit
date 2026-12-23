# Task Model and Metadata

## Static metadata: `task_meta_t` (flash, section `.task_list`)

Generated into `sentry/managers/task_metadata.h` from
`schemas/task/task_metadata.json`; the array is
`task_meta_t __task_meta_table[CONFIG_MAX_TASKS]` placed in `.task_list`
(`kernel/src/managers/task/task_init.c`). Barbican overwrites this section
at integration time with the real per-application metadata.

```c
uint64_t magic;              /* CONFIG_TASK_MAGIC (default 0xdeadcafe,   */
                             /* project-specific)                        */
uint32_t version;
uint32_t label;              /* 32-bit task identity (CONFIG_TASK_LABEL) */
uint8_t  priority;
uint8_t  quantum;
uint32_t capabilities;       /* capability bitmask                       */
job_flags_t flags;           /* autostart / exit policy                  */
uint8_t  domain;

size_t   s_text;             /* flash: task .text base                   */
size_t   text_size;
size_t   s_got;              /* GOT base (RAM)                           */
size_t   got_size;
size_t   rodata_size;
size_t   data_size;
size_t   bss_size;
size_t   heap_size;
size_t   s_svcexchange;      /* RAM base == start of task data region    */

uint16_t stack_size;
uint16_t entrypoint_offset;  /* _start offset from s_text (Thumb bit set)*/
uint16_t finalize_offset;

uint8_t  num_shms;
shmh_t   shms[CONFIG_MAX_SHM_PER_TASK];
uint8_t  num_devs;
devh_t   devs[CONFIG_MAX_DEV_PER_TASK];
uint8_t  num_dmas;
dmah_t   dmas[CONFIG_MAX_DMA_STREAMS_PER_TASK];

uint8_t  task_hmac[32];      /* task content integrity                   */
uint8_t  metadata_hmac[32];  /* metadata integrity                       */
```

Decode slots with the DWARF layout of `task_meta_t` (field offsets depend
on the kernel configuration); do not hardcode offsets. An all-zero slot is
unused.

## Runtime table: `task_t task_table[CONFIG_MAX_TASKS + 1]`

`static` in `kernel/src/managers/task/task_core.c` (needs kernel debug
info). Sorted by label; the extra slot holds the idle task. Fields
(`kernel/src/managers/task/task_core.h`):

```c
layout_resource_t layout[TASK_MAX_RESSOURCES_NUM]; /* MPU regions        */
uint32_t         num_ressources;
const task_meta_t *metadata;          /* back-pointer into .task_list    */
ktaskh_t         handle;
stack_frame_t   *sp;                  /* saved PSP when not running      */
uint32_t         ipcs[CONFIG_MAX_TASKS];  /* pending IPC len per sender  */
uint32_t         sigs[CONFIG_MAX_TASKS];  /* pending signal per sender   */
uint32_t         ints[TASK_EVENT_QUEUE_DEPTH];  /* IRQ FIFO              */
tsk_gpdma_event_queue_t dmas[TASK_EVENT_QUEUE_DEPTH]; /* if CONFIG_HAS_GPDMA */
uint8_t  dmas_head, dmas_bottom;
uint8_t  ints_head, ints_bottom;      /* circular queue indices          */
job_state_t state;
uint32_t returncode;
secure_bool_t sysretassigned;
Status   sysreturn;
secure_bool_t has_respawned;
```

An uninitialized slot has `metadata == NULL`. The queues are circular:
consume from `*_bottom` to `*_head` modulo depth (16).

## Task handles

Public handles are opaque `uint32_t` (`uapi/include/uapi/handle.h`):
`taskh_t`, `devh_t`, `shmh_t`, `dmah_t`. Kernel view of a task handle
(`task_core.h`, packed, low bits first on little-endian):

```
bits  0-19  rerun   (increments on job respawn)
bits 20-27  id      (table/label-ordered task id)
bits 28-30  family  (HANDLE_TASKID == 0)
```

A stale handle (old `rerun`) no longer matches the live table entry — this
is the anti-reuse mechanism. To resolve a handle on target, compare it with
`task_table[i].handle` for each slot.

## Labels and task naming

- `label` is the only task identity on target. It comes from the
  application's Kconfig `CONFIG_TASK_LABEL`.
- Idle task: label `SCHED_IDLE_TASK_LABEL == 0xCAFE` (built with the
  kernel, own ELF `output/build/kernel/idle/idle.elf`).
- Autotest task: label `SCHED_AUTOTEST_TASK_LABEL == 0xBABE`
  (only with `CONFIG_BUILD_TARGET_AUTOTEST`).
- Human-readable names exist only in the build: match a metadata slot's
  `s_text`/`s_svcexchange` with the named regions of
  `output/build/camelot_private/layout.json`.

## Job states: `job_state_t` (`kernel/include/sentry/job.h`)

| Value | Name | Value | Name |
|------:|------|------:|------|
| 0 | `JOB_STATE_NOTSTARTED` | 6 | `JOB_STATE_ABORTING` |
| 1 | `JOB_STATE_READY` | 7 | `JOB_STATE_FINISHED` |
| 2 | `JOB_STATE_SLEEPING` | 8 | `JOB_STATE_IPC_SEND_BLOCKED` |
| 3 | `JOB_STATE_SLEEPING_DEEP` | 9 | `JOB_STATE_WAITFOREVENT` |
| 4 | `JOB_STATE_FAULT` | 10 | `JOB_STATE_YIELDED` |
| 5 | `JOB_STATE_SECURITY` | | |

## Scheduler

Default scheduler: RRMQ (round-robin, multi-queue, quantum-based),
`kernel/src/sched/sched_rrmq.c`; alternatives `sched_fifo.c`,
`sched_rma.c`. Exported entry points (aliases): `sched_schedule`,
`sched_elect`, `sched_get_current`, `sched_init`, `sched_refresh`.
Private state: `sched_rrmq_ctx` (`sched_rrmq_context_t`) with `primary` /
`secondary` queues and `current_job`. Higher `priority` wins; `quantum`
decrements per tick, job rotates when exhausted.

To observe scheduling: break on `sched_elect`, read the returned `taskh_t`
(in `r0` at return), resolve it through `task_table` and `metadata->label`.

## Job start

`mgr_task_start()` (task_core.c) launches the first job after boot. Each
job's initial frame is forged with PC = `s_text + entrypoint_offset`
(application `_start`), initial argument pair (thread id, SSP seed) and
exception return to Thread mode on PSP. On respawn, `rerun` increments and
`has_respawned` is set.
