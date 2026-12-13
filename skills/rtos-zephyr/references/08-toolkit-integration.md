# Silicore Toolkit Integration

How the toolkit's GDB commands map onto Zephyr internals, and what to do
manually when a command is not applicable. Full behavioral documentation:
`doc/rtos-zephyr.md` in the toolkit repository.

## `rtos` — first-class Zephyr support

```gdb
rtos select zephyr
rtos load-project --from <build-dir>      # directory containing build_info.yml
rtos show                                  # cached build identity, segments, Kconfig
rtos show threads                          # live thread list (stopped target)
rtos show task <name|0xaddr>               # one thread: state, stack, context, wait
rtos show object sem|mutex|event <0xaddr>  # sync-object state + waiters
rtos showsched <n>                         # n pre-switch PendSV observations
```

What `load-project` does (and therefore requires):

- Reads `build_info.yml` (schema `0.1.0`) for application/board/version
  identity; the board must agree with `zephyr/.config`
  (`CONFIG_ARCH="arm"`, `CONFIG_CPU_CORTEX_M=y`).
- Loads only the final `zephyr/zephyr.elf` (ELF32 LE Arm, defined
  `_kernel`, embedded DWARF); keeps `zephyr/zephyr.dts` as an audit
  artifact without decoding it.
- Accepts single-image build directories only — point it at a sysbuild
  subimage directory, not the sysbuild root.
- Does not flash, reset, resume, read the target, or run CMake/West.

Live inspection supports Zephyr **4.1 through 4.x** Cortex-M builds and
anchors field/type lookup to the loaded ELF's DWARF (no fixed offsets).
Older or unrecognized versions keep build loading but disable live
decoding — state-bit meanings are not guessed across kernel ABIs.

## Thread commands vs. kernel structures

- `rtos show threads` walks `_kernel.threads` → `next_thread`
  (`CONFIG_THREAD_MONITOR=y`), bounded at 4096 entries, failing
  explicitly on cycles/corruption rather than truncating. Without the
  monitor the list is explicitly incomplete (current/idle CPU references
  only).
- `rtos show task` resolves unique names (`CONFIG_THREAD_NAME=y`) or a
  hexadecimal `k_thread` address (never evaluated as an expression).
  It decodes `thread_state` bit-combinations as-is, priority,
  `user_options`, entry (monitor builds), `stack_info` bounds, SP-based
  instantaneous usage, and the `0xAA` watermark estimate
  (`CONFIG_INIT_STACKS=y`, labeled an estimate).
- Context: the **current** thread's registers come from the newest GDB
  frame (single-CPU, Thread-mode stop only); an **inactive** thread's
  R4-R11/PSP come from `callee_saved` and its stacked 8-word frame, with
  EXC_RETURN deciding basic vs FP-extended layout. Saved PC/LR are
  symbolized as evidence, not an invented backtrace. USE_SWITCH,
  userspace dual stacks, TrustZone variants and SMP report context as
  unavailable instead of guessing.
- `rtos show object` decodes `k_sem` (count/limit), `k_mutex`
  (owner/lock_count), `k_event` (posted mask, per-waiter masks) at a
  caller-supplied address, and walks `wait_q.waitq` waiters only for
  simple wait queues (`CONFIG_WAITQ_SIMPLE`, named `CONFIG_WAITQ_DUMB`
  in 4.1), bounded at 4096, verifying each waiter's `pended_on`
  back-pointer. Scalable (rbtree) wait queues report waiter enumeration
  as unavailable, never as zero waiters.
- Timeout remaining-time is deliberately not reported (backend-specific
  delta encodings; see
  [04-synchronization-and-timeouts.md](04-synchronization-and-timeouts.md)).

## `rtos showsched` — scheduler observations

Installs one breakpoint at the exact entry of `z_arm_pendsv`, records
`_kernel.cpus[0].current` → `_kernel.ready_q.cache` per hit (1–4096
observations), then releases the breakpoint. Observations are
**pre-switch**: the final stop happens before the switch completes, and
an interrupt may still change the candidate. Requires mono-CPU
(`CONFIG_MP_MAX_NUM_CPUS=1`), no USE_SWITCH/SMP/TrustZone. The user
continues execution explicitly; the command never resumes the target.

## `fault_info` — fault attribution

`fault_info` decodes fault registers and the stacked frame. For a Zephyr
target, complete the analysis with:

1. `_kernel.cpus[0].nested` and the active SP bank: MSP → ISR/kernel
   path, PSP → thread fault.
2. Attribute a PSP to a thread via each thread's `stack_info` bounds
   (`rtos show threads`, then `rtos show task`).
3. Check overflow evidence: SP below `stack_info.start`, dead
   `0xF0F0F0F0` sentinel, exhausted `0xAA` fill.
4. Breakpoints on `z_fatal_error` / `k_sys_fatal_error_handler` catch
   panics before a `CONFIG_RESET_ON_FATAL_ERROR` reboot.

## `firmware_identity_check` — loaded ELF vs. target flash

Build metadata and names never prove the flash contains the analyzed
build. Before trusting symbol-based reasoning, run the remote
`firmware_identity_check` agent tool (RPC `analyze.firmware_identity`):
it fingerprints the loaded `zephyr.elf`, reads back its `PT_LOAD` regions
from target flash, spot-checks symbol addresses, and returns an explicit
verdict — confirmed on the verified regions, partial, divergent, or
unverifiable. With MCUboot, remember the flashed image may be the signed,
slot-offset variant. On divergence, reload the matching build before any
further analysis.

## `memmap` / `svd` / `secscan` / `lscpu`

- `memmap`: reconstruct the physical map; every `zephyr.elf` segment must
  fall inside real flash/SRAM (mind MCUboot slot offsets).
- `svd`: resolve peripheral addresses in fault analysis and driver
  debugging; devicetree names and SVD names usually correlate.
- `secscan`: MPU/SAU state — expect MPU guards only when
  `CONFIG_HW_STACK_PROTECTION`/`CONFIG_USERSPACE`/`CONFIG_MPU_STACK_GUARD`
  are set; TrustZone state per `CONFIG_TRUSTED_EXECUTION_*`.
- `lscpu`: confirm the core matches the board qualifiers from
  `build_info.yml`.

## Remote use (silicore-dashboard)

```text
project /path/to/build-dir zephyr
project /path/to/build-dir zephyr --workspace /path/to/west-workspace
audit
```

The client transfers exactly four artifacts (`build_info.yml`,
`zephyr/zephyr.elf`, `zephyr/.config`, `zephyr/zephyr.dts`); the audit
context records their sizes and SHA-256 digests. `--workspace` optionally
authorizes source reads through aliases (`build`, `application`,
`zephyr`, `module-NAME` from `zephyr_modules.txt`) — declared paths alone
never authorize reads, and source inventories are build declarations, not
proof of linkage.

## When the toolkit command is unavailable

| Need | Manual fallback |
|------|-----------------|
| Thread list | registry walk over `_kernel.threads` (see 07-critical-symbols) |
| Thread state | `p thread->base.thread_state`, decode the bitmask |
| Scheduler trace | `b z_arm_pendsv`, read `_kernel.cpus[0].current` and `_kernel.ready_q.cache` |
| Stack usage | `stack_info` bounds + saved `callee_saved.psp`; scan `0xAA` fill |
| Sync object | `p my_sem` / `p my_mutex` / `p my_event` with DWARF |
| Waiters | walk `wait_q.waitq` dlist, subtract `qnode_dlist` offset (bounded) |
| Fault context | CFSR/HFSR/MMFAR/BFAR + stacked frame per `arm-cortex-m` references |
