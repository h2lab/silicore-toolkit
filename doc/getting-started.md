# Installation and first session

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

## Choose a session mode

Use **the server and client** to supervise the probe server and GDB together,
inspect live logs, and browse peripherals in a terminal dashboard. Use **direct
GDB** when you already have a working GDB session or want its native interface.
The toolkit commands are the same in both modes.

## Server and client

Choose an [example configuration](configuration-examples.md), save it as
`servercfg.json`, and adapt the probe, target and executable paths. Run:

```console
pyGdbServer servercfg.json
```

In another terminal, activate the installed environment and connect to the
WebSocket address selected in the configuration:

```console
silicore-dashboard ws://localhost:1234
```

Use the configured port: the OpenOCD example uses `1235`, whereas the pyOCD
example uses `1234`. The server starts the OCD, connects GDB, imports the toolkit
and runs the configured initialization commands before accepting clients.

Enter `lscpu` in the client prompt to inspect the processor. Use `gdb info
registers` for a native GDB command and `monitor help` for OCD commands. Enter
`quit` to close only the client; `quit --all` also stops the supervised session.

Use `upload FILE` and `download FILE [DIR]` in the dashboard to transfer
files between the client and server. Transfers are confined to the server
workspace: uploads install the file there, and downloads read from it and
save to the client's current directory by default. Server-side names are
plain file names of at most 128 characters, without directory components.
For example, after creating `memory.bin` on the server with GDB, enter
`download memory.bin ./dumps`. Local paths containing spaces can be quoted.
Downloads use bounded chunks and can transfer files larger than the
upload limit.

Use `ls` without arguments to list the server workspace. Use `erase FILE` to
delete one file there, with the same server-side filename restrictions.
Directories cannot be deleted; symbolic links are removed without following
their targets. When an LLM agent proposes this deletion, explicit auditor
approval is required before execution.

![Terminal dashboard](silicore-dashboard.png)

See [server and client reference](pygdbserver.md) for configuration, logs,
remote-access precautions and automation.

To work with an LLM agent in the dashboard, see
[agent-assisted audit](agent.md).

## Direct GDB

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

## Discover a target without an SVD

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

## Inspect a peripheral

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
loading may need network access; loading a local SVD works offline. The client
also exposes loaded peripherals in its interactive tree.

Register reads can have hardware side effects, and `svd write` changes target
state. Consult the device reference manual before accessing sensitive registers.
See the [SVD command reference](svd.md) for syntax and limitations.

## Common startup problems

| Symptom | Check |
| --- | --- |
| GDB cannot import `pyGdbToolkit`, `elftools` or `yaml` | Check embedded Python compatibility and configure the trusted environment's `site-packages` through `gdb-args` with `-iex`, as above. Activating the venv alone may not affect GDB; `gdb-init` is too late. Restart the server/GDB afterward. |
| OCD fails to start | Executable path, board scripts, probe identifier, USB permissions and other processes using the probe. |
| Client cannot connect | Server startup completed, configured WebSocket host and port, and firewall rules. |
| SVD loading fails | Network access, supported target identity, or use `svd read` with a local file; `memmap discover` works independently of SVD loading. |
| A command cannot read target memory | Target connection, selected core, halt state and debug-access restrictions. |

Keep the API on loopback for local sessions. Remote access requires a trusted
network and appropriate TLS/authentication protection; the server configuration
alone does not provide those protections.
