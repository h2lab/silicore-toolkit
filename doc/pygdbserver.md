<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# pyGdbServer

`pyGdbServer` is a standalone executable using pyGdbToolkit. It supervises the
OCD and GDB, connects GDB to the target, loads the toolkit, and exposes the
debug session to network clients.

## Start

```console
python -m pip install -e .
pyGdbServer stm32u5a5.json
```

Startup is ordered: OCD, OCD GDB-port readiness, GDB MI3 (MI2 fallback), target
connection, `python import pyGdbToolkit`, configured GDB initialization, and
finally the public API. A failed stage stops the complete stack.

## Configuration

```json
{
  "gdb-path": "gdb-multiarch",
  "gdb-args": [],
  "ocd-path": "pyocd",
  "ocd-identifier": "pyocd",
  "ocd-args": ["gdbserver", "--port", "{gdb_port}", "-T", "{telnet_port}"],
  "listen-address": "127.0.0.1:1234",
  "gdb-init": ["monitor reset halt"],
  "log-directory": ".pygdbserver-logs",
  "startup-timeout": 15
}
```

| Field | Meaning |
|---|---|
| `gdb-path` | GDB executable. |
| `gdb-args` | Extra GDB arguments, including early Python environment setup via `-iex` when needed (see below). They must not establish the target connection. |
| `ocd-path` | pyOCD, OpenOCD, SEGGER JLinkGDBServer (including JLinkGDBServerCLExe), QEMU, or another GDB-server executable. |
| `ocd-identifier` | Backend protocol: `jlinkgdbserver`, `openocd`, `pyocd`, or `qemu`. Overrides executable-name inference, including for wrappers. Legacy files may omit it. |
| `ocd-args` | OCD arguments. `{gdb_port}`, `{telnet_port}`, and `{loopback}` are expanded. J-Link also supports `{swo_port}`. Known backends receive GDB port arguments automatically when omitted; QEMU requires `-gdb tcp:{loopback}:{gdb_port}` when supplied explicitly. Telnet and SWO arguments must be supplied explicitly outside cluster mode. |
| `listen-address` | Public WebSocket address. Port `0` requests a dynamic API port. |
| `gdb-init` | GDB CLI commands run after connection and toolkit loading. |
| `log-directory` | Parent of timestamped run-log directories. |
| `startup-timeout` | Per-stage timeout in seconds. |
| `jlink-core-devices` | Optional mapping of non-negative core IDs to unique SEGGER device selectors. Allowed only for `ocd-identifier: jlinkgdbserver` (or a legacy inferred J-Link backend). The initial `-device` must belong to the mapping. |
| `target` | Optional declared metadata reported by [`target.context`](server-api.md#targetcontext): `mcu`, `revision` (non-empty strings), and `debug-transport` (`jtag` or `swd`). Other keys are rejected. |

The OCD GDB endpoint and raw MI adapter always bind to `127.0.0.1` with dynamic
ports. The raw MI adapter is for local diagnostics; clients should use the API.
When exposing the public API beyond loopback, place it behind a trusted network
or a TLS and authentication reverse proxy.

### GDB Python environment

The server's Python interpreter and GDB's embedded Python have separate import
paths. Activating a venv for `pyGdbServer` does not guarantee that GDB can import
that environment's dependencies, even when the toolkit source itself is found.
For example, `No module named 'elftools'` can occur despite `pyelftools` being
installed and declared as a project dependency.

Find the trusted server environment's package directory with
`python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])'`, then
configure its **absolute** path:

```json
"gdb-args": [
  "-iex",
  "python import site; site.addsitedir('/absolute/path/to/venv/lib/python3.13/site-packages')"
]
```

Merge this field into the full configuration; retain other required arguments.
The directory and installed packages must be compatible with GDB's embedded
Python. `site.addsitedir` processes `.pth` files, so only use an environment you
trust. Do not copy the example Python version/path without checking your setup.
This must run through `gdb-args`, **not `gdb-init`**, because the latter executes
after `import pyGdbToolkit`. Restart the server/GDB after changing it.
See [loading the module](using-gdb.md#loading-the-module) for a hardware-free
dependency import check.

### QEMU: hardware-free targets and CI

Set `ocd-path` to `qemu-system-arm` and `ocd-identifier` to `qemu`.
QEMU occupies the OCD process slot: it emulates the board and provides the
GDB remote endpoint itself. No OpenOCD, pyOCD, proxy or physical debug probe is
needed. pyGdbServer runs on the host and supervises QEMU, then GDB, then the
WebSocket API using its normal startup/shutdown sequence.

The backend adds `-gdb tcp:127.0.0.1:<dynamic-port>` when `-gdb` is absent,
and adds `-S` when omitted so the CPU is stopped before GDB connects.
An explicit endpoint must be `-gdb tcp:{loopback}:{gdb_port}` (literal
`127.0.0.1` is also accepted). Fixed/public endpoints, duplicate endpoints,
`-s` and `-daemonize` are rejected. GDB uses `extended-remote`; startup readiness
checks the loopback socket. No Telnet port is passed to QEMU.

Use the [QEMU STM32 example](configuration-examples.md#qemu-with-stm32f405-no-probe).
Supply firmware built for the emulated board, with a valid vector table.
`-kernel` loads the target image; `symbol-file` in `gdb-init` loads its ELF
symbols into GDB. Relative image and symbol paths are resolved from the server's
working directory, not the configuration directory.

Monitor requests use QEMU's HMP dialect, not OpenOCD Tcl or pyOCD commands:

```gdb
monitor help
monitor info registers
monitor system_reset
```

For QEMU, `command.execute` (including `gdb monitor ...`) and
`mi.execute` console requests route monitor commands through the checked OCD
backend. This routing belongs to the QEMU OCD adapter, not the generic MI
transport; other OCD modes keep their commands unchanged.
The same check applies to `gdb-init`. An HMP `unknown command` response
becomes an explicit GDB error and JSON-RPC `-32000` error, for example:
`QEMU mode does not support monitor command 'reset halt'`.
Invalid monitor arguments also become errors rather than successful results.
Startup fails if a configured initialization command is rejected.
`system_reset` resets the emulated system; it is not an alias for
OpenOCD's `reset halt`. Use it while stopped when a stopped reset is required.
After a successful reset, the backend flushes GDB's register/frame cache and
invalidates cached toolkit inspection so subsequent reads reflect the reset.

The toolkit detects QEMU independently from HMP help and reports CPU contexts
from GDB threads in the currently attached emulated CPU cluster. It does not
automatically attach other clusters or claim a physical-core inventory.
DP/AP commands fail explicitly because QEMU does not expose a physical debug
port. Unsupported STM32 registers and CoreSight tables can prevent automatic
MCU/SVD identification; use `svd read <file.svd>` for an explicit SVD. Loading
an SVD does not implement missing peripherals.

This mode supports reproducible CI tests of the real GDB/MI/WebSocket stack,
memory access, breakpoints, execution and error handling without hardware:

```console
tox -e qemu
```

The dedicated environment runs only the new QEMU functional suite with real
QEMU and Python-enabled GDB. It generates a tiny bootable firmware without a
cross-compiler, uses dynamic ports and temporary logs, and terminates both
processes after each test. Install `qemu-system-arm` and `gdb-multiarch` on the
CI runner; GDB must embed Python 3.12+ with the toolkit's Python dependencies
available. The suite supplies the test environment's pure-Python dependencies
to GDB. A QEMU build must provide `netduinoplus2`, `stm32vldiscovery` and
`b-l475e-iot01a` (`qemu-system-arm -machine help`).
Use `PYGDB_QEMU` and `PYGDB_QEMU_GDB` to override executable names or paths.
Requested functional tests fail if tools are missing; ordinary test runs skip
them unless `PYGDB_QEMU_TESTS=1`. Existing tests remain unchanged.

This is not a substitute for hardware validation of Flash programming,
electrical debug access, STM32-specific security protections, or real-time
peripheral behavior. The listed STM32 models do not emulate STM32U5 or STM32N6.

### J-Link

For `JLinkGDBServer` or `JLinkGDBServerCLExe`, pyGdbServer connects using
`target remote`; other OCDs retain `target extended-remote`. J-Link does not
support extended-remote mode.

Set `ocd-path` to your SEGGER executable and supply your target-specific
`-device`, `-if`, probe selection, and speed arguments in `ocd-args`.
pyGdbServer adds `-localhostonly 1` and `-port` with its allocated GDB port.
An explicit `-port` (or `-p`) must use `{gdb_port}`; `-localhostonly 0` is rejected.
For multiple instances, configure `-telnetport {telnet_port}` explicitly and
use `-swoport {swo_port}`. In `jlinkgdbserver` mode, pyGdbServer allocates three
distinct loopback ports together for GDB, Telnet and SWO, including single-core
sessions. The SWO placeholder is not supported for other backend identifiers.
Explicit fixed SWO ports remain supported, but can conflict across instances.

```json
{
  "ocd-identifier": "jlinkgdbserver",
  "ocd-path": "JLinkGDBServer",
  "ocd-args": [
    "-device", "YOUR_DEVICE", "-if", "JTAG",
    "-port", "{gdb_port}",
    "-telnetport", "{telnet_port}",
    "-swoport", "{swo_port}"
  ]
}
```

This fragment only illustrates the port settings. Complete the target-specific
arguments and other fields using the [configuration examples](configuration-examples.md).

J-Link identification and ADIv5 JTAG-DPv0 AP inspection are supported.
Successful J-Link connection logs also provide the attached Cortex-M identity
to `dap core` and the core RPCs. The single local core `0` has scope
`attached-core-only`; selecting it does not change target state. An unknown
log format leaves identity unavailable. Discovery of other SoC cores,
switching to unconfigured cores and J-Link SWD/ADIv6 AP inspection are not implemented.
AP selection is local to toolkit profiling; it does not reroute GDB memory
accesses. See [ocd.md](ocd.md).

Configured J-Link multicore sessions require **pyGdbServer** to supervise
per-core servers and register their endpoints with GDB. This mechanism is
independent of device spelling and CPU model; actual identity evidence depends
on the architecture-specific reader. See [SMP support](smp.md) for context
models, generic configuration, supervision, and safety limitations.

An {ref}`i.MX8MP Cortex-M7 J-Link example <imx8mp-m7-jlink>`
provides the `MIMX8ML6_M7` JTAG configuration, startup commands and port settings.
An {ref}`i.MX8MP Cortex-A53 J-Link example <imx8mp-a53-jlink>`
provides the `MIMX8ML6_A53_0` configuration with AArch64 GDB setup and no startup
reset. Its `jlink-core-devices` mapping enables per-core cluster pivots using
`dap core` and the core RPCs. pyGdbServer supervises one J-Link process per
configured core and allocates distinct GDB, Telnet and SWO ports for each.
Additional GDB inferiors are attached lazily and available architectural
identity is checked after selection. Startup normally halts every configured core; shared-target
reset/load initialization is rejected and `-noreset -noir` is enforced.
Removing the mapping keeps the ordinary single-server configuration.
This is not an atomic all-core halt/resume interface; see [dap.md](dap.md) for
SMP limitations and [lscpu.md](lscpu.md) for AArch64 CPU-report support.

### OpenOCD AArch64 SMP

The {ref}`i.MX8MP Cortex-A53 OpenOCD example <imx8mp-a53-openocd>` uses the
same physical J-Link probe through OpenOCD's `jlink` adapter. Declare
`ocd-identifier: openocd`, select an executable built with `jlink` and `aarch64`
support, and supply the target Tcl file. Do not add `jlink-core-devices`;
OpenOCD owns the SMP group and exposes named hardware-core threads on one GDB
endpoint. pyGdbServer uses `extended-remote`, and no extra GDB inferiors or
per-core server processes are created.

The toolkit's OpenOCD backend synchronizes the selected GDB thread and monitor
target before subsequent CPU/AP operations. `dap core`, the core RPCs, GDB
register/breakpoint commands and AArch64 `lscpu` use the same public interface
as the JLinkGDBServer mode, but register availability and halt/resume behavior
remain backend-specific. See [SMP support](smp.md) for a side-by-side comparison.
The example starts with `init; halt`, not reset; connecting still halts the
running cluster. Its explicit APB debug view allows external MIDR reading without
creating a fifth GDB CPU context or examining the auxiliary M7.

### Multiple instances on the same loopback address

Use a different public `listen-address` port in each instance's JSON file.
pyGdbServer selects distinct free GDB and Telnet ports on `127.0.0.1` using the
operating system's port-`0` allocation and substitutes them for `{gdb_port}` and
`{telnet_port}` in `ocd-args`. J-Link additionally allocates `{swo_port}` in the
same operation. The sockets are held during allocation to ensure
the ports differ, then released before OCD starts. Another process could still
claim a port between allocation and OCD startup.

For **pyOCD**, keep `--port {gdb_port}` for GDB and add `-T {telnet_port}`
(equivalently, `--telnet-port {telnet_port}`) to use the allocated Telnet port instead of
the default `4444`. Each option and its value must be separate JSON strings:

```json
{
  "ocd-path": "pyocd",
  "ocd-args": ["gdbserver", "--port", "{gdb_port}", "-T", "{telnet_port}"]
}
```

pyGdbServer supplies `{telnet_port}` but does **not** add the Telnet option
automatically. Add it explicitly to each configuration used for concurrent
pyOCD instances. Existing configurations without this placeholder retain their
Telnet settings, including `-T 0` if allocation by pyOCD itself is preferred.

For **OpenOCD**, use `gdb_port {gdb_port}` for GDB and configure both auxiliary
listeners: Telnet defaults to `4444` and TCL to `6666`. Their equivalent dynamic
port settings are `-c "telnet_port {telnet_port}"` and `-c "tcl_port 0"`.
The Telnet port comes from pyGdbServer; TCL port allocation remains OpenOCD's
responsibility:

```json
{
  "ocd-path": "openocd",
  "ocd-args": [
    "-c", "gdb_port {gdb_port}",
    "-c", "telnet_port {telnet_port}",
    "-c", "tcl_port 0",
    "-f", "interface/stlink.cfg",
    "-f", "target/stm32f4x.cfg"
  ]
}
```

Replace the interface and target files with those for your hardware. If Telnet
and TCL are not needed, use `telnet_port disabled` and `tcl_port disabled`
instead. Alternatively, assign distinct fixed ports to each instance.
These settings must be applied before OpenOCD's `init`; configuration scripts
must not override them. pyGdbServer adds neither the Telnet nor the TCL settings.
Any additional listeners enabled by your OCD configuration also need distinct
ports or must be disabled.

See the [pyOCD GDB server documentation](https://pyocd.io/docs/gdbserver.html)
and [OpenOCD TCP/IP port configuration](https://openocd.org/doc/html/Server-Configuration.html#TCP_002fIP-Ports).


## Going further

- The JSON-RPC protocol and the complete method reference are in the
  [server JSON API](server-api.md) chapter.
- Day-to-day use of the terminal client, project loading and audit mode are
  covered in [using the server and the dashboard](server-dashboard.md).
- Ready-to-adapt configuration files are collected in the
  [configuration examples](configuration-examples.md).
