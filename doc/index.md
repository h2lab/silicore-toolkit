<!--
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# silicore-toolkit User Guide

silicore-toolkit provides GDB commands for inspecting embedded targets, a
supervised debug server, and a terminal dashboard that can attach an LLM
agent. The first part of this guide is for users: start with the quickstart,
then follow the chapter matching your session mode — direct GDB, or server
and dashboard — and the LLM chapter to work with an agent. The second part
describes the internals of each block for developers and curious readers.

```{toctree}
:maxdepth: 2
:caption: Quickstart

quickstart
```

```{toctree}
:maxdepth: 2
:caption: Using the toolkit with GDB

using-gdb
lscpu
dap
smp
memmap
svd
fault_info
secscan
rtos
rtos-zephyr
rtos-camelot
```

```{toctree}
:maxdepth: 2
:caption: Using the server and the dashboard

server-dashboard
pygdbserver
configuration-examples
```

```{toctree}
:maxdepth: 2
:caption: Using an LLM with the dashboard

llm-usage
```

```{toctree}
:maxdepth: 2
:caption: Internals

architecture
firmware-analysis
session
ocd
providers-svd
server-api
llm
rtos-validation
```
