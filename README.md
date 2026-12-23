<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# silicore-toolkit

**Embedded Firmware Investigation & Security Auditing**

[![Quality](https://github.com/h2lab/silicore-toolkit/actions/workflows/quality.yml/badge.svg)](https://github.com/h2lab/silicore-toolkit/actions/workflows/quality.yml)
[![REUSE Compliance](https://github.com/h2lab/silicore-toolkit/actions/workflows/reuse.yml/badge.svg)](https://github.com/h2lab/silicore-toolkit/actions/workflows/reuse.yml)
[![Documentation Status](https://readthedocs.org/projects/silicore-toolkit/badge/?version=latest)](https://silicore-toolkit.readthedocs.io/en/latest/)
[![PyPI version](https://img.shields.io/pypi/v/silicore-toolkit)](https://pypi.org/project/silicore-toolkit/)
[![Python versions](https://img.shields.io/pypi/pyversions/silicore-toolkit)](https://pypi.org/project/silicore-toolkit/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

<img src="doc/logo.png" alt="silicore-toolkit logo" width="200">

Silicore Toolkit is an **embedded firmware investigation and security auditing platform**, with a focus on Arm Cortex-M microcontrollers.

It combines firmware reverse engineering, hardware-aware analysis, live target inspection and AI-assisted investigations to help security engineers understand how firmware interacts with its underlying hardware and identify areas that require security assessment.

Silicore can work with an existing firmware image, a connected target, or both. Its analysis results, hardware correlations and audit evidence are designed to remain traceable and reviewable by the auditor.

## Why Silicore?

Embedded firmware security cannot be assessed by looking at source code or disassembled instructions alone. Understanding a firmware requires connecting several perspectives:

- **The binary:** functions, instructions, control flow, memory references and call relationships.
- **The hardware:** processor, memory map, peripherals, registers and device-specific configuration.
- **The execution environment:** live target state, debug access, faults and RTOS activity.
- **The security context:** requirements, evidence, potential weaknesses and validation results.

Silicore brings these perspectives together in one investigation environment.

## Core capabilities

### Firmware reverse engineering

Silicore uses angr and Capstone by default to analyse ELF images and supported
raw firmware segments. Ghidra is available as an optional analysis backend.

- Import ELF and raw binary firmware images.
- Acquire firmware images from a connected target.
- Analyse functions, instructions, calls and control-flow information.
- Inspect decompiled code and memory references with Ghidra.
- Resolve additional indirect references when possible with Ghidra.
- Preserve image metadata, analysis results and their identities.

Ghidra is an optional integration and requires a compatible local installation.

### Hardware-aware firmware analysis

Silicore connects reverse-engineering results to the hardware description of the target.

Using CMSIS-SVD descriptions, it correlates firmware memory references with peripheral registers and builds hardware activity profiles.

- Map memory references to peripheral and register definitions.
- Inspect MMIO activity by function and peripheral.
- Identify patterns of hardware access using configurable recognition rules.
- Generate evidence-backed function and peripheral interpretations.
- Preserve unmatched references and confidence information.

This makes it possible to investigate not only what a function does at the instruction level, but also which hardware resources it appears to interact with.

Static references and inferred register accesses are analysis evidence; they do not, by themselves, prove that an access occurs at runtime.

### Live target inspection and debugging

Silicore also provides a GDB-based toolkit for interacting with physical and emulated embedded targets.

Capabilities include:

- Processor and debug access-port identification.
- Core and memory-map inspection.
- Memory discovery and bounded memory reads.
- CMSIS-SVD peripheral and register inspection.
- Cortex-M fault analysis.
- Security configuration inspection.
- RTOS-aware inspection for supported Camelot and Zephyr environments.
- Profiling and execution-time investigation.

It works alongside supported GDB servers and debug probes, including pyOCD, OpenOCD and SEGGER J-Link, as well as QEMU-based workflows.

### AI-assisted investigations

An optional LLM agent can assist the auditor through natural-language requests.

It can use Silicore's inspection, analysis and project tools to investigate firmware behaviour, explore hardware interactions and organise findings.

Supported providers include:

- GitHub Copilot.
- OpenAI-compatible endpoints, including local inference servers.
- Existing OpenCode V2 servers.

The agent is not given unrestricted access to the target. Tool calls pass through local policy checks, and operations considered risky require explicit auditor approval.

Optional provider-independent skills provide domain knowledge for Cortex-M, memory analysis, reverse engineering and supported RTOS environments.

### Audit evidence and reporting

Silicore includes dedicated data models for firmware analysis and audit workflows.

The architecture separates technical analysis from security assessment:

- **`silicore_analysis`** provides normalized firmware analysis, hardware correlation, MMIO profiles and technical evidence.
- **`silicore_audit`** provides audit projects, artefacts, requirements, evidence, findings, reviews and assessment results.
- **The dashboard and AI harness** orchestrate investigations, expose tools and record auditor interactions and decisions.

This separation keeps technical observations distinct from security conclusions and makes findings easier to review and reproduce.

Audit sessions can be recorded and exported as structured JSON dossiers.

## Architecture

```mermaid
flowchart TD
    A["Firmware inputs"] --> B["silicore_analysis"]
    A --> C["Live target inspection"]

    A1["ELF / BIN"] --> A
    A2["Target firmware dump"] --> A
    A3["Sources and project metadata"] --> A

    B --> D["angr / Ghidra analysis"]
    B --> E["Normalized firmware model"]
    B --> F["SVD / MMIO correlation"]
    C --> G["GDB / OCD / target observations"]

    D --> H["Technical evidence"]
    E --> H
    F --> H
    G --> H

    H --> I["silicore_audit"]
    I --> J["Requirements and assessment"]
    I --> K["Findings and reviews"]
    I --> L["Audit reports"]

    M["Dashboard and AI harness"] --> B
    M --> C
    M --> I
```

The main architectural principle is that **analysis produces technical facts and evidence; audit logic evaluates them against security objectives**.

An AI model can assist with interpretation and investigation, but it does not replace the audit data model, local execution policies or auditor validation.

## Typical workflows

### 1. Analyse an existing firmware image

Use this workflow when an ELF or binary is available but the target is not connected.

1. Import the firmware image.
2. Run analysis with the default angr provider, or explicitly enable Ghidra.
3. Explore functions and calls; Ghidra also provides decompilation and memory references.
4. Load the matching CMSIS-SVD description.
5. Correlate firmware references with peripherals and registers.
6. Review evidence and hardware recognition proposals.

### 2. Investigate a connected target

Use this workflow when a board and debug probe are available.

1. Connect through a supported GDB server.
2. Inspect the processor, debug access ports and memory map.
3. Load the target's SVD description.
4. Inspect registers, faults, memory and RTOS state.
5. Capture firmware when appropriate.
6. Compare the captured image with an existing firmware analysis.

### 3. Conduct an AI-assisted audit

Use the dashboard to combine project information, firmware analysis and live target observations.

1. Load a project and its relevant artefacts.
2. Refresh the audit and target context.
3. Attach an LLM provider.
4. Request an investigation in natural language.
5. Inspect the proposed operations and their evidence.
6. Approve or reject operations requiring authorization.
7. Record conclusions and export the audit dossier.

## Getting started

### Requirements

- Python 3.13 or newer.
- GDB with compatible embedded Python support for live target workflows.
- A supported debug probe and GDB server, or QEMU for emulated targets.
- A compatible local Ghidra installation and Java environment for optional Ghidra analysis.

### Installation

Install the toolkit in a virtual environment:

```console
python3 -m venv .venv
. .venv/bin/activate
python -m pip install silicore-toolkit
```

The project is packaged as two PyPI distributions:

- `silicore-toolkit` provides the GDB toolkit and the server-side
  `pyGdbServer`, including its JSON-RPC interface.
- `silicore-dashboard` provides the dashboard, audit and analysis modules. It
  connects to the server through that JSON-RPC interface, which defines their
  functional compatibility, including when they run on different machines.

The dashboard also depends on the toolkit's host-safe Python contracts, so
installing it installs a compatible `silicore-toolkit` locally; this does not
start a local server. The current packages restrict that dependency to the
1.5 release series.

The base installation contains only the toolkit and server. Install the
dashboard and its analysis, audit and LLM dependencies separately:

```console
python -m pip install "silicore-toolkit[dashboard]"
```

This installs the separate `silicore-dashboard` distribution, including angr,
Capstone, Triton, the Copilot SDK, the HTTP clients for OpenAI-compatible and
OpenCode providers, and PDF export. OpenCode itself is a separate server and
must be provisioned on its host.

Ghidra is the only optional dashboard integration:

```console
# Includes the dashboard and PyGhidra
python -m pip install "silicore-toolkit[ghidra]"
```

The Ghidra integration additionally requires a compatible Ghidra installation and Java environment. See the documentation for configuration details.

For development from a checkout, install both local distributions together:

```console
python -m pip install -e . -e ./dashboard
```

Releases publish two distributions at the same repository version. Build from
the desired Git tag with complete Git history and tags: shallow checkouts can
produce an incorrect version. Use empty output directories, then publish both
to the same package index:

```console
python -m pip install build twine
python -m build --outdir dist/toolkit .
python -m build --outdir dist/dashboard dashboard
python -m twine check dist/toolkit/* dist/dashboard/*
python -m twine upload dist/dashboard/*
python -m twine upload dist/toolkit/*
```

The dependency bounds in both `pyproject.toml` files must be updated together
when leaving the current 1.5 release series. Test the archives with
`tox -e packaging`.

### Start a supervised debug session

Start the server with a configuration adapted to your board and probe:

```console
pyGdbServer servercfg.json
```

In another terminal, launch the dashboard:

```console
silicore-dashboard ws://localhost:1234
```

The dashboard provides a terminal interface for GDB, OCD and toolkit commands, live target information, peripheral inspection and optional AI-assisted investigations.

### Enable firmware reverse engineering

With a compatible local Ghidra installation:

```console
silicore-dashboard ws://localhost:1234 \
    --firmware-workspace ./firmware-workspace \
    --enable-ghidra \
    --ghidra-home /path/to/ghidra
```

For an ELF image, use the dashboard command prompt:

```text
firmware import ./build/firmware.elf
firmware list
firmware analyze IMAGE_ID
```

Then inspect functions and correlate the analysis with the appropriate SVD description:

```text
firmware functions IMAGE_ID
firmware correlate IMAGE_ID ghidra-v1.json ./device.svd
```

See the firmware reverse-engineering chapter for the complete workflow, including raw binaries, target acquisition and indirect-reference resolution.

## Documentation

The complete user guide covers installation, configuration, commands and investigation workflows.

- [Quickstart](doc/quickstart.md)
- [Firmware reverse engineering and hardware correlation](doc/server-dashboard.md#firmware-reverse-engineering-in-the-dashboard)
- [Server and dashboard](doc/server-dashboard.md)
- [LLM-assisted investigations](doc/llm-usage.md)
- [LLM integration and security model](doc/llm.md)
- [Memory discovery](doc/memmap.md)
- [Configuration examples](doc/configuration-examples.md)
- [Full documentation](https://silicore-toolkit.readthedocs.io/)

## Scope and limitations

Silicore is an investigation and audit-support toolkit. Its outputs must be interpreted in the context of the available firmware, hardware description and observations.

In particular:

- Static analysis does not prove that a code path or MMIO access is executed.
- Hardware recognition rules and AI-generated interpretations require review.
- A firmware image imported from disk is not automatically proven to match the firmware running on a connected target.
- Local source files are not automatically proven to correspond to the analysed binary.
- Side-channel and fault-injection weaknesses generally require dedicated measurements or physical experiments for validation.

Silicore aims to make evidence, provenance, uncertainty and review decisions explicit rather than presenting unverified interpretations as security guarantees.

## Development and tests

Run the test suites with tox:

```console
tox -e py312
tox -e client
tox -e qemu
```

- `py312`: GDB-side toolkit and server tests using a fake GDB module.
- `client`: dashboard and LLM client tests without GDB or a target.
- `qemu`: opt-in functional tests using QEMU and GDB.

Build the documentation with:

```console
tox -e docs
```

See [documentation build details](doc/README.md) and [contributing guidelines](CONTRIBUTING.md).

## Security

Report security vulnerabilities privately according to [SECURITY.md](SECURITY.md). Do not disclose vulnerabilities through public issues.

The server API should remain bound to loopback for local sessions unless appropriate network, TLS and authentication protections are configured.

## License

Silicore Toolkit is released under the [Apache License 2.0](LICENSE).

## Contributing and security

Contributions are welcome through issues and pull requests; see the
[contributing guide](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).
Report security vulnerabilities privately as described in the
[security policy](SECURITY.md), never through public issues.
silicore-toolkit is released under the [Apache-2.0 license](LICENSE).
