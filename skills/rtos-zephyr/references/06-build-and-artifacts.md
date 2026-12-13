# Build System and Artifacts

## West workspace layout

A Zephyr project is normally a **West workspace**:

```
zephyr-workspace/
├── .west/                      ← workspace marker/config
├── zephyr/                     ← kernel tree (version in VERSION file)
├── modules/                    ← HALs, crypto, fs... (west.yml projects)
├── bootloader/mcuboot/         ← optional MCUboot
├── <application>/              ← app: CMakeLists.txt, prj.conf, src/
│   ├── CMakeLists.txt
│   ├── prj.conf                ← application Kconfig fragment
│   └── src/main.c
└── build[-name]/               ← one build directory per configuration
```

`west build -b <board> <app-dir>` (or CMake+Ninja directly) produces the
build directory. The board target may carry qualifiers
(`board@rev/soc/variant`, e.g. `nucleo_u5a5zj_q/stm32u5a5xx`).

## Build directory artifacts

```
build/
├── build_info.yml              ← build identity (see below)
├── CMakeCache.txt, build.ninja, compile_commands.json
├── zephyr_modules.txt          ← module name/source-dir records
├── zephyr_settings.txt
├── app/                        ← application objects
└── zephyr/
    ├── zephyr.elf              ← FINAL linked image (symbols + DWARF)
    ├── zephyr_pre0.elf         ← pre-link pass, DO NOT analyze
    ├── zephyr.map              ← linker map (authoritative placement)
    ├── .config                 ← effective Kconfig
    ├── zephyr.dts              ← generated devicetree
    ├── zephyr.bin / zephyr.hex ← flashable images
    └── include/generated/      ← autoconf.h, devicetree headers
```

Analysis rules:

- Always use the final `zephyr/zephyr.elf`. Pre-link images
  (`zephyr_pre0.elf`) have different addresses for generated tables.
- `zephyr/.config` is the ground truth for which kernel features and
  structure fields exist in this build — `prj.conf` is only the request.
- `zephyr.map` resolves "what is at this address" questions.
- `zephyr.bin`/`zephyr.hex` are what gets flashed; with MCUboot the image
  may be signed/offset (`zephyr.signed.*`), so flash addresses can differ
  from ELF VMAs by the slot offset.

## `build_info.yml`

Generated identity record (schema version `0.1.0`):

```yaml
version: '0.1.0'
cmake:
  application:
    source-dir: /abs/path/to/app
  board:
    name: nucleo_u5a5zj_q
    qualifiers: stm32u5a5xx
  zephyr:
    zephyr-base: /abs/path/to/zephyr
    version: 4.5.99
```

Paths inside are the **original compilation paths**: metadata, not
guaranteed-valid local directories (copied build trees go stale). The
Zephyr `version` is a declared string, not a verified Git revision.

## Sysbuild and multi-image builds

`west build --sysbuild` produces a parent directory with per-image
subdirectories (e.g. `build/mcuboot/`, `build/<app>/`), each with its own
`zephyr/zephyr.elf`. For analysis, work per image: pick the subdirectory
of the image you are debugging. The Silicore Toolkit Zephyr loader accepts
only a **single-image build directory** (one `build_info.yml` +
`zephyr/zephyr.elf`), not a sysbuild root.

With MCUboot, the bootloader and the application are separate images with
separate ELFs; a fault in the boot path needs the MCUboot ELF, not the
application's.

## Matching artifacts to the running target

Build artifacts prove nothing about the flash contents:

- Verify identity before symbol-based reasoning
  (`firmware_identity_check`, see
  [08-toolkit-integration.md](08-toolkit-integration.md)).
- `CONFIG_BOOT_BANNER` output (version + build) on the console is weak
  but useful corroboration.
- Local source trees may have moved on since the build; `build_info.yml`
  and `zephyr_modules.txt` describe what was declared at build time, not
  what is in the ELF. Treat module inventories as declarations, not
  proof of linkage.

## GDB quick start (manual)

```gdb
file build/zephyr/zephyr.elf
target extended-remote :3333        # or your probe's port
monitor halt                        # probe-specific
p _kernel.cpus[0].current->name     # needs CONFIG_THREAD_NAME
```

No add-symbol-file juggling is needed for single-image builds — one ELF
covers kernel and application.
