# Camelot-OS Architecture Overview

## Components

| Component | Role | Repository |
|-----------|------|------------|
| Sentry kernel | Micro-kernel: scheduling, MPU isolation, syscall gate, device/SHM/DMA brokering | camelot-os/sentry-kernel |
| Shield | Userspace runtime and small libc for applications | camelot-os/shield |
| Barbican | Project manager: fetches, configures, builds and integrates the firmware | camelot-os/barbican |
| UAPI | Kernel/userspace contract (`uapi/` inside sentry-kernel, C headers + Rust crate `sentry-uapi`) | camelot-os/sentry-kernel |

Design highlights of the Sentry micro-kernel:

- **Fully static**: every task, device, SHM and DMA stream is declared at
  build time. The kernel has no allocator and no dynamic task creation.
- **Capability-based**: each task metadata carries a `capabilities` bitmask
  checked by every syscall gate (devices, SHM, DMA, PM, debug...).
- **MPU-enforced isolation**: one task at a time is mapped; task switches
  reprogram MPU regions from the per-task layout table.
- **Single exchange window**: all data crossing the kernel/userspace
  boundary goes through the per-task SVC exchange area.

## Kernel boot flow (Cortex-M)

```
Reset_Handler                    kernel/src/arch/asm-cortex-m/handler.c
  └─ _entrypoint                 kernel/src/startup/entrypoint.c
       ├─ mgr_interrupt_init, mgr_clock_init, mgr_io_init
       ├─ mgr_debug_init         (non-release builds)
       ├─ mgr_security_init, mgr_mm_init
       ├─ mgr_task_init          parse .task_list, build task_table,
       │                         forge initial stack frames
       ├─ mgr_device_init, DMA/SHM managers
       └─ mgr_task_start         map first elected job, drop to Thread
                                 mode on PSP at _start of that task
```

`mgr_task_init` walks `__task_meta_table[]` (section `.task_list`),
sanitizes each slot (magic check against `CONFIG_TASK_MAGIC`, HMAC checks
when enabled), sorts tasks by label and populates `task_table[]`.

## Kernel managers

Source layout under `kernel/src/`:

| Manager | Path | Responsibility |
|---------|------|----------------|
| task | `managers/task/` | metadata parsing, task table, context, events |
| memory | `managers/memory/` | MPU layout forging and mapping |
| interrupt | `managers/interrupt/` | IRQ → owner task routing |
| device | `managers/device/` | device handles and mapping rights |
| security | `managers/security/` | entropy, capability backing |
| debug | `managers/debug/` | printk ring buffer, log output |
| io / clock / dma | `managers/io`, `managers/clock`, `managers/dma` | BSP-facing services |
| syscall gates | `syscalls/sysgate_*.c` | one `gate_*` function per syscall |
| scheduler | `sched/` | RRMQ (default), FIFO, RMA variants |

## Execution model

- Handler mode (kernel) runs on **MSP**; Thread mode (tasks) on **PSP**.
- `Default_SubHandler` saves the interrupted task frame (`save_context`)
  and restores the elected one (`restore_context`).
- A job's first frame is forged by `mgr_task_initialize_sp(0UL, stack_top,
  s_text + entrypoint_offset, s_got)`
  (`kernel/include/sentry/arch/asm-cortex-m/thread.h`): exception return to
  Thread mode / PSP, PC = application `_start` (Thumb bit handled by the
  metadata offset).

## Debug features

- Logging: `printk()` formats into a file-static ring buffer `dbgbuf`
  (type `debug_buffer_t`, `kernel/src/managers/debug/log_lexer.c`);
  accessors `log_get_dbgbuf()` / `log_get_dbgbuf_offset()`. Output is
  compiled out when `CONFIG_BUILD_TARGET_RELEASE` is set; verbosity is
  `CONFIG_DEBUG_LEVEL`.
- `SYSCALL_LOG` lets tasks emit text placed in their exchange area; the
  kernel copies it to the debug output (usually a UART).
- Build flavors: `CONFIG_BUILD_TARGET_DEBUG`, `CONFIG_BUILD_TARGET_RELEASE`,
  `CONFIG_BUILD_TARGET_AUTOTEST` (adds the autotest task, label `0xBABE`).
- `CONFIG_SECU_RESET_ON_USERFAULT` controls whether a faulting task causes
  reset or state `JOB_STATE_FAULT`.

## Documentation

Concepts (job model, capabilities, syscall semantics) are documented at
https://sentry-kernel.readthedocs.io/ — use it for behavioral questions;
use this skill's reference files for symbol-level facts.
