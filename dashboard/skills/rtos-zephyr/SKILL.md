---
name: rtos-zephyr
description: >
  On-target analysis of Zephyr RTOS firmware on Arm Cortex-M. Covers the
  thread model and kernel state, scheduling and the PendSV context switch,
  synchronization objects and wait queues, per-thread stack layout and
  instrumentation, West workspace and build-directory artifacts, and the
  critical symbols to locate for each analysis topic. Use when debugging,
  inspecting or reverse-analyzing a Zephyr application on a live Cortex-M
  target or from its build artifacts, and when correlating Silicore Toolkit
  commands with Zephyr internals.
---

# Zephyr RTOS — On-Target Analysis

## Purpose

Provide the structural knowledge required to analyze a Zephyr firmware on
target with GDB: which kernel data structures exist, where they live, which
symbols to look for per topic, how threads are created and named, and how
scheduling and synchronization work.

Zephyr is a configurable, monolithic RTOS: the kernel, drivers, subsystems
and the application are compiled and linked into **one image**
(`zephyr/zephyr.elf` in the build directory). All threads share that image
and, unless `CONFIG_USERSPACE` is enabled, one privilege level and address
space. Nearly every structure field described here is conditional on
Kconfig options: always decode through the build's DWARF, never through
hardcoded offsets.

Upstream documentation: https://docs.zephyrproject.org/ — use it for API
semantics; use this skill's reference files for symbol-level facts. The
structure facts here were verified against a Zephyr 4.5 development tree;
field presence varies with version and configuration.

## Companion skills

- `arm-cortex-m`: Cortex-M architecture, exception model and instructions.
- `arm-cortex-m-memory-analysis`: generic memory-map and stack methodology.
- `arm-cortex-m-reverse-engineering`: firmware investigation workflow.
- `rtos-camelot`: the Camelot-OS/Sentry equivalent of this skill.

This skill adds the Zephyr-specific layer on top of them.

## Key facts to anchor every analysis

1. A thread's identity is the address of its `struct k_thread` (`k_tid_t`).
   Names are optional (`CONFIG_THREAD_NAME`), bounded by
   `CONFIG_THREAD_MAX_NAME_LEN`, and may collide.
2. Global kernel state is `struct z_kernel _kernel`: per-CPU slots
   (`cpus[].current`, `cpus[].idle_thread`, `cpus[].nested`,
   `cpus[].irq_stack`) and the ready queue whose non-SMP `cache` field
   always points at the next thread to run.
3. The exhaustive thread registry `_kernel.threads` →
   `k_thread.next_thread` exists **only** with `CONFIG_THREAD_MONITOR=y`.
   Without it, only CPU references (current/idle) are discoverable; ready
   queues and static-init records are not a complete inventory.
4. `thread_state` is a bitmask (dummy, pending, sleeping, dead, suspended,
   aborting, suspending, queued), not an enum: combinations are normal.
5. Priorities are signed: cooperative threads are negative
   (`-CONFIG_NUM_COOP_PRIORITIES`..-1), preemptible 0..
   `CONFIG_NUM_PREEMPT_PRIORITIES-1`, idle = `CONFIG_NUM_PREEMPT_PRIORITIES`.
   Lower value = higher priority.
6. On Cortex-M (without `CONFIG_USE_SWITCH`), the context switch is
   `z_arm_pendsv`: R4-R11 + PSP go to `k_thread.callee_saved`; the
   hardware 8-word basic frame (r0-r3, r12, lr, pc, xPSR) stays on the
   thread's stack at the saved PSP. EXC_RETURN distinguishes FP-extended
   frames.
7. Thread stacks are described by `stack_info` (`start`, `size`, `delta`;
   initial SP = `start + size - delta`) only with
   `CONFIG_THREAD_STACK_INFO=y`. `CONFIG_INIT_STACKS=y` fills stacks with
   `0xAA` for watermark estimation; `CONFIG_STACK_SENTINEL=y` places
   `0xF0F0F0F0` at the lowest word.
8. Handlers run on MSP (`_kernel.cpus[].irq_stack`, `z_interrupt_stacks`);
   threads run on PSP. "Current" means scheduled by the kernel — an ISR
   may actually be executing.

## Analysis methodology

1. Identify the **build directory** (contains `build_info.yml`) and load
   the final `zephyr/zephyr.elf` — never `zephyr_pre0.elf` or other
   pre-link images.
2. Read the static truth first: `zephyr/.config` (which observability
   options exist), `build_info.yml` (board, qualifiers, Zephyr version),
   `zephyr/zephyr.map` placement.
3. Correlate with live state on a stopped target: `_kernel.cpus[].current`,
   the thread registry, per-thread `thread_state`, saved `callee_saved`
   context, wait queues.
4. Resolve thread identity through `k_thread` addresses; treat names as
   convenience labels only.
5. For stack questions, compute bounds from `stack_info` and distinguish
   instantaneous SP depth from the `0xAA`-fill watermark estimate.
6. Report evidence and confidence; distinguish build-time declarations
   (static init records, Kconfig) from runtime observations, and state
   which Kconfig option gates each observation.

## Silicore Toolkit integration

Prefer toolkit commands over manual probing:

- `rtos select zephyr`, then `rtos load-project --from <build-dir>`:
  validates and loads the single-image build (metadata, ELF, Kconfig,
  devicetree).
- `rtos show`: cached build identity, ELF segments and selected Kconfig.
- `rtos show threads`: live thread list via the monitor registry.
- `rtos show task <name|0xaddr>`: one thread's state, stack bounds and
  usage, saved or live register context, pending wait queue.
- `rtos show object sem|mutex|event <0xaddr>`: synchronization-object
  state and bounded waiter enumeration.
- `rtos showsched <n>`: records `n` pre-switch observations at
  `z_arm_pendsv` entry (current → ready-cache candidate).
- `fault_info`: decode faults; combine with thread stack bounds to
  attribute a fault to a thread.
- `memmap`, `svd`, `secscan`, `lscpu`, `dap`: generic target inspection.
- `firmware_identity_check` (remote dashboard agent tool): verify that the
  loaded `zephyr.elf` matches the target flash before relying on
  symbol-based analysis; the verdict is explicit (confirmed on the
  verified regions, partial, divergent, or unverifiable).

Reference files explain which symbols and structures these commands rely
on, and what to inspect manually when a command is unavailable.

## Reference files

| File | Content |
|------|---------|
| [01-architecture-overview.md](references/01-architecture-overview.md) | Image model, boot flow, execution model, observability Kconfig |
| [02-thread-model.md](references/02-thread-model.md) | `k_thread`, `_thread_base`, states, priorities, registry, static threads |
| [03-scheduling-and-context-switch.md](references/03-scheduling-and-context-switch.md) | Ready queue, `_kernel`/`_cpu`, PendSV, saved context, FP frames |
| [04-synchronization-and-timeouts.md](references/04-synchronization-and-timeouts.md) | Wait queues, `k_sem`/`k_mutex`/`k_event`, pending threads, timeouts |
| [05-memory-and-stacks.md](references/05-memory-and-stacks.md) | Stack objects, `stack_info`, fills and sentinels, ISR stacks, userspace |
| [06-build-and-artifacts.md](references/06-build-and-artifacts.md) | West workspace, build directory, `build_info.yml`, which ELF to load |
| [07-critical-symbols.md](references/07-critical-symbols.md) | Symbol quick reference by analysis topic |
| [08-toolkit-integration.md](references/08-toolkit-integration.md) | Mapping Silicore Toolkit commands to Zephyr internals |

## Safety rules

- Never write to target memory during diagnostic-only investigation.
- Stop all GDB threads of the target before decoding kernel structures;
  halting inside a kernel update can expose inconsistent intermediate
  data, and an error does not establish persistent corruption.
- Breakpoints inside PendSV/SysTick paths stall every thread and perturb
  timing; account for this when the application is timing-sensitive.
- Decoding requires the image's DWARF debug info; strip-level ELFs allow
  symbol lookup but not structure decoding.
- Do not guess state-bit meanings or structure layouts across kernel
  versions: field presence and semantics follow this build's Kconfig and
  DWARF, and kernel-private layouts change between releases.
- Thread names and declared Kconfig values are build claims; verify
  firmware identity before trusting symbol-based conclusions.
