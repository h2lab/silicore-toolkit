# Project Layout and Build Artifacts

## `project.toml`

A Camelot project root is identified by `project.toml`:

```toml
name = 'Dynamics demo Project'
version = 'v0.0.1'
dts = 'dts/sample.dts'              # device tree: memory + reserved regions
crossfile = 'cm33-none-eabi-gcc.ini'  # toolchain definition

[kernel]                             # Sentry kernel
scm.git.uri = '...'
scm.git.revision = 'v0.4.8'
config = 'configs/sentry/nucleo_u5a5.config'

[runtime]                            # Shield
scm.git.uri = '...'
config = 'configs/shield/shield.config'

[application.hello]                  # one table per application
scm.git.uri = '...'
config = 'configs/hello/hello.config'
build.backend = 'cargo'              # or 'meson'
depends = []
provides = ['hello.elf']             # produced executable(s)
```

- The `[application.<name>]` key is the application's human name.
- `provides[0]` names the ELF that Barbican relinks into
  `camelot_private/`.
- `configs/*/*.config` are Kconfig fragments (kernel platform config,
  Shield config, per-task label/priority/stack/heap/capabilities).
- The DTS declares the SoC memories and reserved regions used by the
  layout generator.

## Barbican pipeline

CLI (`barbican` console script): `download`, `update`, `setup`,
`dumpspecs`. `setup` generates a Ninja build; the actual build is `ninja`.
Integration steps (`src/camelot/barbican/project.py`):

1. Build kernel, Shield and apps with their own backends (partial links).
2. Dummy link apps → `*.dummy.elf`, `dummy_layout.json`.
3. Generate final `layout.json` from DTS + ELF sizes (MPU-aligned)
   (`_internals/gen_memory_layout.py`).
4. Generate per-app linker scripts (`<app>.lds`) and **relink** each app at
   its final addresses (`_internals/relink_elf.py`,
   `relocation/elfutils.py`).
5. Produce per-app `.hex` and `.meta` (task metadata blob,
   `_internals/gen_task_metadata_bin.py`).
6. **Patch the kernel ELF**: concatenate the `.meta` blobs into the
   kernel's `.task_list` section (`_internals/kernel_fixup.py`).
7. Merge app + kernel + idle HEX with `srec_cat` →
   `output/build/firmware.hex`.

`barbican dumpspecs` prints the layout from
`output/build/camelot_private/layout.json`.

## Output tree and which file to use

```
<project>/output/
├── build/
│   ├── firmware.hex                  ← final combined image (flashing)
│   ├── camelot_private/              ← INTEGRATION ARTIFACTS (use these)
│   │   ├── sentry-kernel.elf         ← kernel ELF WITH patched .task_list
│   │   ├── <app>.elf                 ← relinked app ELFs (final addresses)
│   │   ├── <app>.hex, <app>.meta, <app>.lds
│   │   ├── <app>.dummy.elf           ← pre-layout artifact: ignore
│   │   ├── layout.json               ← authoritative final placement
│   │   └── dummy_layout.json         ← preliminary: ignore
│   ├── kernel/
│   │   ├── kernel/sentry-kernel.elf  ← package build (unpatched)
│   │   ├── idle/idle.elf             ← idle task ELF
│   │   └── kernel/include/sentry/managers/task_metadata.h  ← generated
│   ├── runtime/                      ← Shield build
│   └── <app>/                        ← per-app package builds (not final)
├── staging/usr/local/bin/            ← installed copies (pre-integration)
├── src/<package>/                    ← fetched sources
├── sysroot/, target/, host/, images/
```

### GDB loading recipe

```gdb
file output/build/camelot_private/sentry-kernel.elf
add-symbol-file output/build/camelot_private/hello.elf   # already at final VMA
add-symbol-file output/build/kernel/idle/idle.elf
```

The relinked app ELFs are linked at their final addresses: no offset is
needed. The kernel Kconfig values (e.g. `CONFIG_SVC_EXCHANGE_AREA_LEN`,
`CONFIG_MAX_TASKS`, `CONFIG_TASK_MAGIC`) are available in
`output/build/kernel/subprojects/kconfig-*/generated_kconfig.json`.

### Pitfalls

- Debugging with `staging/` or package-build ELFs gives wrong addresses
  and an unpatched `.task_list`.
- `firmware.hex` has no symbols; it is only for flashing.
- After any rebuild, reload both ELFs and `layout.json`: placement may
  change with task sizes.
