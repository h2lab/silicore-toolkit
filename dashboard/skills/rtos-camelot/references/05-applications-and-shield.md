# Applications and the Shield Runtime

## Entry point

Every Camelot application starts at Shield's
`_start(uint32_t thread_id, uint32_t seed)`
(`src/entrypoint/thread_init.c`, `noreturn`):

1. Receives `thread_id` and a random `seed` from the kernel in `r0`/`r1`
   (the kernel-forged first frame).
2. Does **not** copy `.data` or zero `.bss` — the kernel already did.
3. Sets `__stack_chk_guard` from the seed (SSP failure → exit status 123,
   `__stack_chk_fail`).
4. Runs `__libc_init()` (timer init), seeds Shield's PRNG.
5. Calls `int main(void)`; passes its return value to `__sys_exit()`.

Breakpoint strategy: `_start` of a given app exists in that app's relinked
ELF; after `rtos load-project` (or `add-symbol-file`), `b hello.elf::_start`
or break at `s_text + (entrypoint_offset & ~1)` from metadata.

## Shield C API surface

Public headers (`include/shield/`): `sentry.h`, `errno.h`, `pthread.h`,
`signal.h`, `stdio.h`, `stdlib.h`, `string.h`, `time.h`, `arpa/inet.h`,
`sys/msg.h`, `sys/random.h`.

- **Syscall wrappers**: inline `sys_*` functions in `shield/sentry.h`
  (e.g. `sys_send_ipc`, `sys_send_signal`, `sys_wait_for_event`,
  `sys_log`, GPIO/IRQ/SHM/DMA/PM wrappers). They manage exchange-area
  copies (`copy_to_kernel` / `copy_from_kernel`) around the raw UAPI
  `__sys_*` calls.
- **Logging**: `printf` aliases `shield_printf` (`src/printf.c`): formats
  into a buffer, copies to the exchange area, issues `__sys_log(len)`.
  There is no retained userspace log buffer worth dumping; the kernel debug
  ring (`dbgbuf`) holds the merged output.
- **POSIX-like IPC**: `msgget`/`msgsnd`/`msgrcv` (`src/sys/msg.c`) layer
  message queues over Sentry IPC; max message size is bounded by the
  exchange area minus `exchange_event_t` and a `long`.
- **Signals**: `src/signal.c` + `include/shield/signal.h` wrap Sentry
  signals.
- **No malloc**: Shield does not currently ship a heap allocator; do not
  assume `_sheap`/`_eheap` are used unless the app brings its own
  allocator.
- Exchange access helper: `_memarea_get_svcexcange_event()` (note the
  `svcexcange` spelling) in `src/include/shield/private/coreutils.h`.

## Rust applications

- Crates: `shield` (runtime, `no_std`) + `shield-macros` + `sentry-uapi`.
- `_start(_thread_id: u32, seed: u32) -> !` in
  `rust/src/system/startup.rs`; the `shield_main!` macro generates the
  `#[no_mangle] main` that calls the user's `fn main()`.
- The Rust UAPI exchange symbol is `EXCHANGE_AREA` (`.svcexchange`
  section).

## Per-application configuration

Each app has a Kconfig-style `.config` (referenced by `project.toml`
`config =`). Task-relevant options come from Sentry's `uapi/task.Kconfig`:

| Option | Maps to metadata field |
|--------|------------------------|
| `CONFIG_TASK_LABEL` | `label` (the on-target identity) |
| `CONFIG_TASK_PRIORITY` / `CONFIG_TASK_QUANTUM` | `priority`, `quantum` |
| auto-start / exit policy choices | `flags` |
| `CONFIG_TASK_STACK_SIZE` | `stack_size` |
| `CONFIG_TASK_HEAP_SIZE` | `heap_size` (and relocated `_eheap`) |
| capability options | `capabilities` bitmask |

The application *name* (used for region names in `layout.json`, ELF file
names, build directories) is the `[application.<name>]` key in
`project.toml` — it never appears in target memory; only the label does.

## Build model

Applications are first built by their own backend (`meson`, `cargo`)
against the Shield sysroot, partially linked, then **relinked by Barbican**
with a generated linker script at their final `APP_CODE`/`APP_RAM`
addresses. Always analyze the relinked ELF
(`output/build/camelot_private/<app>.elf`), not the package build output.
