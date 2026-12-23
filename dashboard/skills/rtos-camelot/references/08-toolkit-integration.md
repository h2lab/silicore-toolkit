# Silicore Toolkit Integration

How the toolkit's GDB commands map onto Camelot internals, and what to do
manually when a command is not applicable.

## `rtos` — first-class Camelot support

```gdb
rtos select camelot
rtos load-project --from <project-root>   # directory containing project.toml
rtos show                                  # kernel + per-task mappings, metadata
rtos show task <name>                      # or: rtos show task idle
rtos showsched <n>                         # trace n scheduler elections
```

What `load-project` does (and therefore requires):

- Reads `project.toml`; loads `output/build/camelot_private/sentry-kernel.elf`
  (mandatory, first) then each application's relinked ELF
  (`camelot_private/<provides[0]>`).
- Decodes the `.task_list` section using the DWARF layout of
  `task_meta_t` and the generated
  `output/build/kernel/kernel/include/sentry/managers/task_metadata.h`.
- Names tasks by matching slot `s_text`/`s_svcexchange` against the
  `text`/`ram` regions of `output/build/camelot_private/layout.json`.
- Reads kernel Kconfig values (e.g. `CONFIG_SVC_EXCHANGE_AREA_LEN`) from
  `output/build/kernel/subprojects/kconfig-*/generated_kconfig.json`.

`rtos show task` reads the live `task_table`, resolves `job_state_t`,
computes stack bounds from metadata sizes + exchange length, reads pending
`ipcs`/`sigs`/`ints`/`dmas` queues, and backtraces from the saved
`task_t.sp` frame (`pc`, `prev_lr`, `lr`) when the task is not current.

`rtos showsched` places a breakpoint on `sched_elect`, captures each
returned `taskh_t`, and resolves it through `task_table[i].handle` and
`metadata->label` (idle = `0xCAFE`).

Note: `rtos show threads` and `rtos show object` are intentionally
unavailable for Camelot — tasks are static; use `rtos show` /
`rtos show task`.

## `fault_info` — fault attribution

`fault_info` decodes fault status registers and the stacked frame. For a
Camelot target, complete the analysis with:

1. The faulting SP bank: Thread-mode faults use PSP → a task fault.
2. Locate the task: PSP (or stacked PC) inside a `layout.json` region.
3. `rtos show task <name>` to check state (`JOB_STATE_FAULT` /
   `JOB_STATE_SECURITY` after kernel handling) and stack usage.
4. Remember `CONFIG_SECU_RESET_ON_USERFAULT`: the board may reset before
   you can observe the fault; break on the kernel fault handlers early.

## `memmap` — layout cross-check

Use `memmap` to reconstruct the physical map, then overlay `layout.json`
regions: every task text/ram region must fall inside real flash/SRAM.
Mismatches indicate a stale `layout.json` or wrong ELF set.

## `firmware_identity_check` — loaded ELFs vs. target flash

Task metadata, `layout.json` and local sources never prove that the firmware
in flash is the analyzed build. Before trusting symbol-based reasoning (task
decoding, fault attribution, scheduler traces), run the remote
`firmware_identity_check` agent tool (RPC `analyze.firmware_identity`): it
fingerprints every ELF loaded in GDB (kernel plus relinked applications),
reads their loadable `PT_LOAD` regions back from target flash, spot-checks
symbol addresses, and returns an explicit verdict — confirmed on the verified
regions, partial, divergent, or unverifiable — with per-region reasons. A
transferred artifact's SHA-256 only proves the file arrived intact; correlate
it with the digests this check reports for the ELFs GDB actually loaded. On
divergence, reload the matching project before any further Camelot analysis.

## `svd` — device-side correlation

Task IRQ events carry raw IRQ numbers; `svd` (with the board's SVD loaded)
resolves them to peripheral names. The toolkit's Camelot task inspection
already uses the loaded SVD to label pending IRQs. Mapped device regions in
`task_t.layout` correspond to peripheral base addresses from the SVD.

## `secscan` / `lscpu` / `dap`

- `secscan`: audits MPU/SAU and security state. On Camelot expect: MPU on,
  kernel regions privileged, exactly one unprivileged task mapped.
- `lscpu`: confirms core profile (Sentry supports Armv7-M and Armv8-M).
- `dap`: debug-port level access when the kernel is not running yet.

## Remote use (pyGdbServer)

A remote client can transfer a Camelot project through the
`rtos.project.*` RPCs; the server-side manifest asks for `project.toml`,
the kernel and app ELFs, `layout.json` and the generated
`task_metadata.h` — the same artifacts listed in
[06-project-and-artifacts.md](06-project-and-artifacts.md).

## When the toolkit command is unavailable

| Need | Manual fallback |
|------|-----------------|
| Task list | `x/...` over `.task_list` using `task_meta_t` DWARF layout |
| Task states | `p task_table[i]` (needs kernel debug info) |
| Scheduler trace | `b sched_elect`, `finish`, read `$r0` |
| App name ↔ label | `layout.json` names + metadata `label` fields |
| Stack usage | compute bounds from metadata sizes (see 04-memory-layout) |
| Kernel log | dump `dbgbuf` via `log_get_dbgbuf()` address |
