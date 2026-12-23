# Critical Symbols by Analysis Topic

All kernel symbols live in `camelot_private/sentry-kernel.elf`; several are
`static` and require its DWARF debug info. Application symbols live in each
relinked `<app>.elf`.

## Task inventory and identity

| Symbol / section | Kind | Use |
|------------------|------|-----|
| `.task_list` section / `__task_meta_table` | flash array of `task_meta_t` | static task inventory, labels, placement, capabilities |
| `task_table` | `static task_t[CONFIG_MAX_TASKS+1]` | live states, handles, saved SP, pending events |
| `task_meta_t`, `task_t`, `job_state_t`, `ktaskh_t` | types (DWARF) | decode the above without hardcoding offsets |
| labels `0xCAFE` / `0xBABE` | constants | idle / autotest task identity |

## Scheduling

| Symbol | Use |
|--------|-----|
| `sched_elect` | breakpoint: each return elects a `taskh_t` (in `r0`) |
| `sched_schedule`, `sched_refresh`, `sched_get_current` | queue insertion / quantum refresh / current job |
| `sched_rrmq_ctx` | `static` RRMQ state: queues, `current_job` |

## Syscall observation

| Symbol | Use |
|--------|-----|
| `svc_handler` | all syscalls funnel here (heavy: stalls everything) |
| `svc_lut` | SVC immediate → gate mapping |
| `gate_send_ipc`, `gate_waitforevent`, `gate_exit`, other `gate_*` | per-syscall breakpoints |
| `Default_Handler`, `Default_SubHandler`, `userisr_handler` | exception/IRQ entry, context save/restore |
| `save_context`, `restore_context` | task frame save/restore |

## Boot and initialization

| Symbol | Use |
|--------|-----|
| `Reset_Handler`, `_entrypoint` | kernel boot entry chain |
| `mgr_task_init` | metadata sanitation and table construction |
| `mgr_task_start` | first userspace entry |
| `__vtor_table` | kernel vector table |

## Memory and mapping

| Symbol | Use |
|--------|-----|
| `mgr_mm_map_task` | observes each task mapping switch |
| `mgr_mm_resize_taskdata_to_svcexchange` | exchange-only remap during syscalls |
| `_idle`, `_idle_svcexchange` | idle task placement (kernel linker) |

## Per-application (in each `<app>.elf`)

| Symbol | Use |
|--------|-----|
| `_start` | application entry (`= s_text + (entrypoint_offset & ~1)`) |
| `main` | application logic entry |
| `_s_svcexchange`, `_e_svcexchange` | exchange area bounds |
| `_sgot`/`_egot`, `_sdata`/`_edata`, `_sbss`/`_ebss` | RAM layout checkpoints |
| `_sheap`, `_eheap` | heap bounds (`_eheap` patched at relocation) |
| `__stack_chk_guard`, `__stack_chk_fail` | SSP state and failure handler |
| `shield_printf`, `__sys_log` wrappers | log emission path |
| `EXCHANGE_AREA` | Rust UAPI exchange symbol |

## Logging / debug

| Symbol | Use |
|--------|-----|
| `dbgbuf` (file-static, type `debug_buffer_t`) | kernel log ring buffer (`managers/debug/log_lexer.c`) |
| `log_get_dbgbuf`, `log_get_dbgbuf_offset` | accessors |
| `printk`, `debug_rawlog` | kernel log emission |

## Quick GDB probes

```gdb
# Static task inventory
info scope task_init.c
p sizeof(task_meta_t)
x/8xg &__task_meta_table            # magic of slot 0

# Live task states (needs debug info for static task_table)
p task_table[0].state
p/x task_table[0].handle
p task_table[0].metadata->label

# Who runs now?
p/x $psp                            # match against layout.json ram regions

# One task's pending IRQs
p task_table[2].ints_bottom
p task_table[2].ints_head
p task_table[2].ints

# Exchange area of the current app (app ELF loaded)
x/32xb &_s_svcexchange
```
