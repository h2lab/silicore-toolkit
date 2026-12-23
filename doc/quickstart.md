<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# Quickstart

silicore-toolkit inspects embedded targets through GDB. It can be used
directly inside a GDB session, or through a supervised debug server and a
terminal dashboard. This chapter introduces the three building blocks, then
walks through installation and a first session in each mode.

## Concepts

### The pyGdbToolkit GDB module

`pyGdbToolkit` is a Python module loaded inside GDB. It adds inspection
commands for embedded targets: processor identification, access-port and
multicore control, memory-map discovery, CMSIS-SVD peripheral inspection,
Cortex-M fault decoding, security configuration audits and RTOS-aware task
inspection. The commands read the target through the existing GDB connection;
they work with pyOCD, OpenOCD, SEGGER J-Link GDB servers and QEMU, and do not
replace the debugger or the probe software.

### The pyGdbServer debug server

`pyGdbServer` is a standalone supervisor built on the same toolkit. From a
single configuration file it starts the OCD and GDB, connects GDB to the
target, loads the toolkit, and then exposes the whole debug session to network
clients through a JSON API. It centralizes process lifecycles and logs, so a
session can be shared, scripted or driven remotely instead of being tied to an
interactive GDB terminal.

### The silicore-dashboard client

`silicore-dashboard` is a terminal client that connects to `pyGdbServer`. It
shows live OCD and GDB logs, the target execution state and an expandable
peripheral/register tree, and provides a command prompt for toolkit, GDB and
OCD commands. The dashboard can also attach an LLM agent that assists with
debugging and auditing; every operation the agent proposes remains under local
policy control and auditor approval.

## Installation

Install from PyPI into a virtual environment, or install a checkout:

```console
python3 -m venv .venv
. .venv/bin/activate
python -m pip install silicore-toolkit
# For the dashboard and its analysis and LLM dependencies:
python -m pip install "silicore-toolkit[dashboard]"
```

The base package contains the toolkit and server only. The dashboard is a
separate distribution; Ghidra support is available through
`silicore-toolkit[ghidra]`, which also installs the dashboard.

You need Python 3.13 or newer and a GDB with embedded Python support,
typically `gdb-multiarch` for Arm targets. For direct hardware sessions you
also need a supported debug probe with pyOCD or OpenOCD configured for your
board. GDB's embedded Python must be able to import the installed package; see
[loading the module](using-gdb.md#loading-the-module) if GDB and your virtual
environment disagree.

## Basic usage

### Load the module in GDB

Start GDB with your firmware, connect to your OCD's GDB port, then import the
toolkit:

```gdb
target extended-remote localhost:3333
python import pyGdbToolkit
lscpu
```

All toolkit commands are then available in the GDB prompt. See
[using the toolkit with GDB](using-gdb.md) for the complete workflow and the
command reference.

### Start a server

Write a JSON configuration describing the OCD, GDB and listen address — ready
examples are in [configuration examples](configuration-examples.md) — and run:

```console
pyGdbServer servercfg.json
```

The server starts the OCD, connects GDB, imports the toolkit, runs the
configured initialization commands, then accepts clients. See the
[server reference](pygdbserver.md) for the configuration fields.

### Launch the dashboard

In another terminal, connect the dashboard to the WebSocket address selected
in the server configuration:

```console
silicore-dashboard ws://localhost:1234
```

The screen shows the live logs, the target state, the peripheral tree and a
command prompt.

### Interact through the dashboard prompt

Type commands at the dashboard prompt exactly as in GDB: `lscpu` inspects the
processor, `gdb info registers` runs a native GDB command, and
`monitor help` reaches the OCD. `help` lists the client commands and the
available toolkit commands. Enter `quit` to close only the client, or
`quit --all` to also stop the supervised session. See
[using the server and the dashboard](server-dashboard.md) for file transfers,
projects and audit mode, and
[using an LLM with the dashboard](llm-usage.md) to attach an agent.
