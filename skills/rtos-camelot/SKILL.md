---
name: rtos-camelot
description: >
  On-target analysis of Camelot-OS firmware built on the Sentry micro-kernel,
  the Shield userspace runtime and the Barbican build system. Covers the task
  model and metadata, kernel/userspace exchange mechanics, syscalls and events,
  per-task memory mapping and MPU layout, application entry points and naming,
  project and build-artifact layout, and the critical symbols to locate for
  each analysis topic. Use when debugging, inspecting or reverse-analyzing a
  Camelot project on a live Cortex-M target or from its build artifacts, and
  when correlating Silicore Toolkit commands with Camelot internals.
---

# Camelot-OS / Sentry Kernel — On-Target Analysis

## Purpose

Provide the structural knowledge required to analyze a Camelot-OS firmware
on target with GDB: which data structures exist, where they live, which
symbols to look for per topic, how tasks are named and started, and how the
kernel and applications exchange data.

Camelot-OS is composed of three cooperating projects:

- **Sentry kernel**: a micro-kernel for Armv7-M/Armv8-M with fully static
  task allocation, MPU-enforced isolation and a small syscall gate.
- **Shield**: the userspace runtime and small libc used by applications,
  providing `_start`, syscall wrappers and POSIX-like helpers.
- **Barbican**: the project build tool that compiles the kernel, Shield and
  applications, assigns final memory placement, relinks applications and
  patches task metadata into the kernel image.

Upstream documentation: https://sentry-kernel.readthedocs.io/,
https://github.com/camelot-os/shield, https://github.com/camelot-os/barbican.

## Companion skills

- `arm-cortex-m`: Cortex-M architecture, exception model and instructions.
- `arm-cortex-m-memory-analysis`: generic memory-map and MPU methodology.
- `arm-cortex-m-reverse-engineering`: firmware investigation workflow.
- `rtos-zephyr`: the Zephyr RTOS equivalent of this skill.

This skill adds the Camelot-specific layer on top of them.

## Key facts to anchor every analysis

1. Tasks are fully static. The kernel ELF carries a `.task_list` section
   containing one `task_meta_t` slot per application, patched in by Barbican
   at integration time. There is no dynamic task creation.
2. The live task table is `task_table[CONFIG_MAX_TASKS + 1]`
   (type `task_t`), label-sorted, with the idle task in the extra slot.
   Idle label is `0xCAFE`; autotest label is `0xBABE`.
3. Applications have no name string on target. A task is identified by its
   32-bit `label` from its Kconfig `CONFIG_TASK_LABEL`; human names come from
   the project build (`layout.json` region names and per-app ELF files).
4. Every task's RAM begins with its **SVC exchange area**
   (`s_svcexchange`, `CONFIG_SVC_EXCHANGE_AREA_LEN` bytes, default 128):
   the only kernel/userspace data exchange window. Userspace symbol:
   `_s_svcexchange`.
5. Syscalls are SVC instructions; the Cortex-M handler decodes the SVC
   immediate from `pc - 2` and dispatches through the `svc_lut` table.
   Arguments are the stacked `r0`-`r2`.
6. Application ELFs from package builds are **not** the final images. Debug
   with the relinked ELFs in `output/build/camelot_private/` plus the kernel
   ELF patched with task metadata, and read final placement from
   `output/build/camelot_private/layout.json`.
7. Applications run in Thread mode on PSP; the kernel runs handlers on MSP.
   The entry point of every application is Shield's
   `_start(thread_id, seed)`, located at `s_text + entrypoint_offset`.

## Analysis methodology

1. Identify the project root (`project.toml`) and load the correct ELFs:
   `camelot_private/sentry-kernel.elf` first, then per-application ELFs with
   `add-symbol-file` at their `layout.json` addresses when needed.
2. Read the static truth first: `.task_list` metadata, `layout.json`
   regions, kernel Kconfig (`generated_kconfig.json`).
3. Correlate with live state: `task_table[]` entries, job states, saved
   `sp`, pending event queues, current MPU mapping.
4. Resolve task identity through labels, never through assumed slot order.
5. For userspace faults or stack questions, reconstruct the task RAM layout:
   exchange | GOT | data | bss | heap | stack (each rounded up to 4 bytes).
6. Report evidence and confidence; distinguish build-time declarations from
   runtime observations.

## Silicore Toolkit integration

Prefer toolkit commands over manual probing:

- `rtos select camelot`, then `rtos load-project --from <project-root>`:
  loads kernel/application symbols and decodes `.task_list`.
- `rtos show`: kernel and per-task mappings plus decoded static metadata.
- `rtos show task <name|idle>`: live state, stack usage, pending events,
  saved frame of one task.
- `rtos showsched <n>`: traces the next `n` scheduler elections
  (breakpoint on `sched_elect`).
- `fault_info`: decode faults; combine with the task mapping to attribute
  a fault to a task.
- `memmap`, `svd`, `secscan`, `lscpu`, `dap`: generic target inspection.
- `firmware_identity_check` (remote dashboard agent tool): verify that the
  loaded kernel/application ELFs match the target flash before relying on
  symbol-based analysis; the verdict is explicit (confirmed on the verified
  regions, partial, divergent, or unverifiable).

Reference files explain which symbols and structures these commands rely on,
and what to inspect manually when a command is unavailable.

## Reference files

| File | Content |
|------|---------|
| [01-architecture-overview.md](references/01-architecture-overview.md) | Components, boot flow, kernel managers, debug features |
| [02-task-model.md](references/02-task-model.md) | `task_meta_t`, `task_t`, handles, labels, job states, scheduler |
| [03-syscalls-and-exchange.md](references/03-syscalls-and-exchange.md) | Syscall table, SVC dispatch, exchange area, events, IPC, signals, status codes |
| [04-memory-layout.md](references/04-memory-layout.md) | Per-task memory model, MPU regions, linker symbols, `layout.json` |
| [05-applications-and-shield.md](references/05-applications-and-shield.md) | `_start`, `main`, Shield API, logging, Rust apps, task Kconfig |
| [06-project-and-artifacts.md](references/06-project-and-artifacts.md) | `project.toml`, Barbican pipeline, output tree, which ELF to load |
| [07-critical-symbols.md](references/07-critical-symbols.md) | Symbol quick reference by analysis topic |
| [08-toolkit-integration.md](references/08-toolkit-integration.md) | Mapping Silicore Toolkit commands to Camelot internals |

## Safety rules

- Never write to target memory during diagnostic-only investigation.
- The exchange area may contain sensitive data (IPC payloads, log text);
  treat dumps accordingly.
- Breakpoints inside the SVC path (`svc_handler`, `gate_*`) stall every
  task; prefer `sched_elect` or application-side breakpoints when timing
  matters.
- `task_table` and the debug ring buffer are `static` symbols: they need
  the kernel ELF's debug info, not just its export table.
- Do not infer task health from metadata alone: verify integrity results
  and job states on the live table.
