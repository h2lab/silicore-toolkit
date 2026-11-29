<!--
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# silicore-toolkit User Guide

silicore-toolkit provides GDB commands for inspecting embedded targets, a supervised
debug server, and a terminal dashboard. This guide covers the commands and
configuration used in both direct GDB sessions and client-server sessions.

Start with the installation and first-session chapter, then use the command
reference for your inspection tasks. Technical details are grouped in the
appendices.

```{toctree}
:maxdepth: 2
:caption: Getting started

getting-started
configuration-examples
```

```{toctree}
:maxdepth: 2
:caption: Target inspection

lscpu
dap
smp
memmap
svd
fault_info
secscan
rtos
```

```{toctree}
:maxdepth: 2
:caption: Server and client

pygdbserver
agent
llm
```

```{toctree}
:maxdepth: 2
:caption: Technical appendices

ocd
providers-svd
rtos-camelot
rtos-zephyr
rtos-validation
session
```
