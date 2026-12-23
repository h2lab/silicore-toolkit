# 11 — RTOS reverse engineering

## Objective

Identify an RTOS and reconstruct tasks, scheduling, stacks and
inter-task communication.

## Identification

Look for scheduler symbols, task creation APIs, context-switch routines,
queue/semaphore functions, kernel data structures and characteristic
SysTick/PendSV behavior.

Potential systems include FreeRTOS, Zephyr, CMSIS-RTOS, ThreadX, embOS
and other kernels. Do not identify a kernel from one string or generic
PendSV handler alone.

## Task reconstruction

For each candidate task, identify:

- TCB or equivalent structure.
- Name, if available.
- Entry function.
- Stack pointer and bounds.
- Priority.
- State.
- Scheduling/list membership.
- Evidence and confidence.

Be cautious when reconstructing private kernel structures across
versions and configurations.

## Scheduler

Investigate tick source, PendSV/context switch, ready/blocked queues,
priority selection, idle task, critical sections and scheduler
suspension. Use `arm-cortex-m` for architectural exception mechanics.

## Inter-task communication

Identify queues, mutexes, semaphores, event groups, notifications,
message buffers, shared memory and ring buffers. Reconstruct ownership,
producer/consumer relationships and synchronization where possible.

## Toolkit integration

If silicore-toolkit provides RTOS inspection for the identified kernel,
prefer that supported functionality. Check the installed version,
supported RTOS/version and command help. Do not assume all RTOSes or
kernel versions are supported. Dedicated skills exist for supported
kernels — `rtos-camelot` (Camelot-OS/Sentry) and `rtos-zephyr` (Zephyr
on Cortex-M) — with symbol-level structure references; prefer them over
generic reconstruction once the kernel is identified.

If native inspection is unavailable, reconstruct structures from
evidence and mark version/configuration assumptions explicitly.

For task stack usage, heaps and isolation, see
[RTOS memory analysis](../../arm-cortex-m-memory-analysis/references/12-rtos-memory-analysis.md).

## Deliverables

- RTOS identification and evidence.
- Task inventory and entry points.
- Stack and priority information.
- Scheduler/context-switch model.
- IPC inventory.
- Shared-state and synchronization observations.
- Unresolved kernel-version assumptions.
