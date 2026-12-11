<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# Using the toolkit with GDB

This chapter covers direct GDB sessions: loading the `pyGdbToolkit` module
into GDB, running the inspection commands, and solving the common environment
problems. The same commands are available unchanged through the
[server and dashboard](server-dashboard.md).

## Requirements

- Python 3.12 or newer.
- GDB with embedded Python support, typically `gdb-multiarch` for Arm targets.
- A supported debug probe and pyOCD or OpenOCD configured for your board.
- A connected, powered target. Cortex-M-specific commands require a Cortex-M core.

Install silicore-toolkit from PyPI:

```console
python3 -m venv .venv
. .venv/bin/activate
python -m pip install silicore-toolkit
```

Or, from a checkout:

```console
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

## Loading the module

GDB's embedded Python must be compatible with the Python environment containing
the package. Check its version and import path before connecting:

```console
gdb-multiarch -nx -batch -ex 'python import sys; print(sys.version); print(sys.path)'
```

If GDB cannot import the package, install it using a compatible Python interpreter
or add that environment's `site-packages` directory to GDB's `sys.path`.
This includes runtime dependencies such as PyYAML and pyelftools used by the
Zephyr build loader.

**Activating a virtual environment does not necessarily add its packages to
GDB's embedded Python.** The server can locate the toolkit source while GDB still
cannot import a dependency such as `elftools` (provided by `pyelftools`).
Find the package directory using the Python interpreter that runs the server:

```console
python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])'
```

For server sessions, put that absolute directory in `gdb-args` in your server
configuration, replacing the example path with the result above:

```json
"gdb-args": [
  "-iex",
  "python import site; site.addsitedir('/absolute/path/to/venv/lib/python3.13/site-packages')"
]
```

This is a field to add to your existing JSON configuration. Use a trusted
environment compatible with GDB's Python version; `site.addsitedir` also processes
its `.pth` files. Use `-iex` so the path is available early. Do **not** put this
setup in `gdb-init`: those commands run **after** the toolkit import.
See [server configuration](pygdbserver.md#gdb-python-environment).

Verify dependency imports in a fresh GDB process before connecting to hardware:

```console
gdb-multiarch -nx -batch \
  -iex "python import site; site.addsitedir('/absolute/path/to/venv/lib/python3.13/site-packages')" \
  -ex 'python import yaml, elftools; print(yaml.__file__); print(elftools.__file__)'
```

Restart the server and its GDB process after changing this configuration;
restarting only the client does not reload server-side Python modules.

## Starting a session

Start your board's pyOCD or OpenOCD GDB server separately. Start GDB with your
firmware ELF file, then connect and load the toolkit:

```console
gdb-multiarch firmware.elf
```

```gdb
target extended-remote localhost:3333
monitor reset halt
python import pyGdbToolkit
lscpu
```

Replace `3333` with the port used by your OCD. The reset command is OCD-dependent
and resets the target; omit it if the current target state must be preserved.

## Using the commands

Importing `pyGdbToolkit` registers the commands in the GDB prompt. Each
command has its own reference chapter:

| Command | Purpose | Reference |
| --- | --- | --- |
| `lscpu` | Identify the processor, its architecture and its features. | [lscpu](lscpu.md) |
| `dap` | Inspect access ports and select the active CPU core. | [access ports](dap.md) |
| `smp` | Observe and control multicore targets. | [SMP and multicore](smp.md) |
| `memmap` | Discover, verify and report the memory map. | [memory mapping](memmap.md) |
| `svd` | Load CMSIS-SVD files and inspect peripherals and registers. | [svd](svd.md) |
| `fault_info` | Decode Cortex-M fault state and the faulting context. | [fault_info](fault_info.md) |
| `secscan` | Audit the security configuration (MPU, SAU, RDP…). | [secscan](secscan.md) |
| `rtos` | Load RTOS projects and inspect tasks and scheduling. | [rtos](rtos.md) |

Halt the target before an inspection that requires a consistent snapshot.
Register reads can have hardware side effects, and writes change target state;
consult the device reference manual before accessing sensitive registers.

### Discover a target without an SVD

Memory discovery does not require a loaded SVD or firmware ELF. In a connected,
stopped GDB session:

```gdb
memmap discover --verify
memmap show
memmap report mapping.json
```

The output shows manufacturer/SoC-family identity when available, its confidence
and provenance, regions declared by the server, and point-access results.
PC/SP and supported ARM VTOR/handler pointers identify code, stack and vector
locations even after startup. On ARMv8-M, a ROM/Flash candidate at `0x18000000`
can be supported by these runtime addresses even if the server omits the zone.
It remains a hypothesis, not an automatically discovered physical capacity.
Runtime pointers alone do not establish memory technology or physical sizes.
Hardware-confirmed identity and memory evidence are shared in `SESSION`.
An exact part name supplied by the server remains labelled as server metadata.

Manufacturer windows provide hypotheses when metadata is incomplete:

```gdb
memmap bases st
memmap discover --vendor st
```

These broad windows are not device capacities and are not automatically scanned.
`--verify` samples declared-region endpoints under a global budget; errors do
not prove protection, and successful points do not establish continuous access.
For reviewed explicit ranges omitted from GDB's map, `--ignore-memory-map` can
temporarily relax GDB's local policy; target security remains unchanged.
See [memory mapping](memmap.md) for consent requirements and limitations.

### Inspect a peripheral

Halt the target before an inspection that requires a consistent snapshot. Load
the matching SVD description automatically or supply a local file:

```gdb
svd load
```

```gdb
svd read /path/to/device.svd
svd list
```

Use `svd show` with a peripheral name listed by your device's SVD. Automatic
loading may need network access; loading a local SVD works offline. The
dashboard client also exposes loaded peripherals in its interactive tree.

Register reads can have hardware side effects, and `svd write` changes target
state. Consult the device reference manual before accessing sensitive registers.
See the [SVD command reference](svd.md) for syntax and limitations.

## Common startup problems

| Symptom | Check |
| --- | --- |
| GDB cannot import `pyGdbToolkit`, `elftools` or `yaml` | Check embedded Python compatibility and configure the trusted environment's `site-packages` through `gdb-args` with `-iex`, as above. Activating the venv alone may not affect GDB; `gdb-init` is too late. Restart the server/GDB afterward. |
| OCD fails to start | Executable path, board scripts, probe identifier, USB permissions and other processes using the probe. |
| SVD loading fails | Network access, supported target identity, or use `svd read` with a local file; `memmap discover` works independently of SVD loading. |
| A command cannot read target memory | Target connection, selected core, halt state and debug-access restrictions. |
