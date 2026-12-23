# Zephyr Architecture Overview

## Image model

Zephyr is a configurable, monolithic RTOS. One CMake/West build produces a
**single linked image** combining:

| Component | Source | In the image |
|-----------|--------|--------------|
| Kernel | `zephyr/kernel/` | scheduler, threads, sync objects, timeouts |
| Architecture port | `zephyr/arch/arm/core/cortex_m/` | vectors, PendSV, fault handling |
| Drivers & subsystems | `zephyr/drivers/`, `zephyr/subsys/` | as selected by Kconfig/devicetree |
| HAL modules | `modules/hal/<vendor>/` | vendor low-level code |
| Application | the app's `src/` | `main()` and application threads |

Everything shares the flash/RAM placement of `zephyr/zephyr.elf`. There is
no per-task relink, no per-task metadata section and (without
`CONFIG_USERSPACE`) no privilege separation between threads: all threads
and the kernel run privileged in the same address space.

The build is driven by **Kconfig** (effective values in the build's
`zephyr/.config`) and **devicetree** (generated `zephyr/zephyr.dts`).
Almost every kernel structure field is conditional on Kconfig: the same
source produces different layouts per build, so structure decoding must go
through the image's DWARF.

## Boot flow (Cortex-M)

```
z_arm_reset                      arch/arm/core/cortex_m/reset.S
  └─ z_prep_c                    arch/arm/core/cortex_m/prep_c.c
       │                         (data/bss init, vector table)
       └─ z_cstart               kernel/init.c
            ├─ arch/device init levels (EARLY, PRE_KERNEL_1/2)
            ├─ forge z_main_thread and z_idle_threads[]
            ├─ _kernel.ready_q.cache = &z_main_thread
            └─ arch_switch_to_main_thread
                 └─ bg_thread_main        kernel/init.c
                      ├─ POST_KERNEL / APPLICATION init levels
                      ├─ start static threads (K_THREAD_DEFINE delays)
                      └─ main()           application (weak default exists)
```

- `main()` runs in the context of the **main thread** (`z_main_thread`,
  priority `CONFIG_MAIN_THREAD_PRIORITY`). When `main` returns, the main
  thread exits normally; the system keeps running.
- Each CPU has one **idle thread** (`z_idle_threads[cpu]`, entry `idle()`,
  priority `K_IDLE_PRIO = CONFIG_NUM_PREEMPT_PRIORITIES`).
- `SYS_INIT`/device init functions run at fixed levels; before
  POST_KERNEL the scheduler is not running application threads yet.

## Execution model

- Handler mode (exceptions, ISRs, PendSV) runs on **MSP**; the per-CPU
  interrupt stack is `z_interrupt_stacks[cpu]`
  (`_kernel.cpus[cpu].irq_stack` points at its top).
- Threads run in Thread mode on **PSP**.
- `_kernel.cpus[cpu].nested` counts nested exceptions; nonzero means the
  CPU was halted in Handler mode.
- Context switch is the PendSV exception (`z_arm_pendsv`), pended by the
  scheduler; the SysTick (or other system timer) drives time slicing and
  timeouts. See
  [03-scheduling-and-context-switch.md](03-scheduling-and-context-switch.md).
- Fatal errors funnel into `z_fatal_error(reason, esf)`
  (`kernel/fatal.c`); Arm faults reach it through `z_arm_fault`
  (`arch/arm/core/cortex_m/fault.c`). The weak
  `k_sys_fatal_error_handler` defaults to halting/rebooting per
  `CONFIG_RESET_ON_FATAL_ERROR`.

## Observability Kconfig options

Check the build's `zephyr/.config` before assuming any of these:

| Option | Enables |
|--------|---------|
| `CONFIG_THREAD_MONITOR` | exhaustive registry `_kernel.threads`, per-thread `entry` record |
| `CONFIG_THREAD_NAME` (+ `CONFIG_THREAD_MAX_NAME_LEN`) | `k_thread.name[]` |
| `CONFIG_THREAD_STACK_INFO` | `k_thread.stack_info` bounds |
| `CONFIG_INIT_STACKS` | `0xAA` stack fill → watermark estimation |
| `CONFIG_STACK_SENTINEL` | `0xF0F0F0F0` guard word at stack bottom, checked at switch |
| `CONFIG_DEBUG_THREAD_INFO` | selects monitor + name (+ exported offsets) for debugger awareness |
| `CONFIG_EVENTS` | `k_event` objects and per-thread event fields |
| `CONFIG_SCHED_THREAD_USAGE` | per-thread cycle usage statistics |
| `CONFIG_INSTRUMENT_THREAD_SWITCHING` | `z_thread_mark_switched_in/out` hooks in PendSV |

A debug-friendly build typically also sets `CONFIG_DEBUG=y`,
`CONFIG_DEBUG_OPTIMIZATIONS=y` (`-Og`) and `CONFIG_ASSERT=y`. These
options change structure layouts and code placement: conclusions drawn on
a debug build do not automatically transfer to the release build.

## Version identification

- `build_info.yml` in the build directory records the Zephyr version and
  board (see [06-build-and-artifacts.md](06-build-and-artifacts.md)).
- The kernel tree's `VERSION` file and the `KERNEL_VERSION_*` macros
  define the running version; `CONFIG_BOOT_BANNER` prints it at boot.
- Kernel-private layouts (ready queue, timeout queue, state bits) are not
  ABI-stable across releases: pin every structure claim to this build's
  DWARF.
