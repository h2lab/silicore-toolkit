<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# silicore-toolkit

[![Quality](https://github.com/h2lab/pyGdbToolkit/actions/workflows/quality.yml/badge.svg)](https://github.com/h2lab/pyGdbToolkit/actions/workflows/quality.yml)
[![REUSE Compliance](https://github.com/h2lab/pyGdbToolkit/actions/workflows/reuse.yml/badge.svg)](https://github.com/h2lab/pyGdbToolkit/actions/workflows/reuse.yml)
[![Documentation Status](https://readthedocs.org/projects/silicore-toolkit/badge/?version=latest)](https://silicore-toolkit.readthedocs.io/en/latest/)
[![PyPI version](https://img.shields.io/pypi/v/silicore-toolkit)](https://pypi.org/project/silicore-toolkit/)
[![Python versions](https://img.shields.io/pypi/pyversions/silicore-toolkit)](https://pypi.org/project/silicore-toolkit/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

<img src="doc/logo.png" alt="silicore-toolkit logo" width="200">

GDB commands for inspecting and diagnosing embedded targets, especially Arm
Cortex-M microcontrollers. The toolkit provides processor identification, debug
access-port inspection, memory discovery, fault analysis, SVD peripheral access, profiling,
security auditing and Camelot/Zephyr RTOS inspection.

Use it directly in GDB, or run `pyGdbServer` and `silicore-dashboard` for a supervised
debug session with a terminal dashboard and a JSON-RPC automation interface.

![silicore-dashboard terminal interface](doc/silicore-dashboard.png)

## Installation

Requires Python 3.12+, GDB with compatible embedded Python, and a debug probe
with a supported OCD, or QEMU for an emulated target. Install from PyPI:

```console
python3 -m venv .venv
. .venv/bin/activate
python -m pip install silicore-toolkit
```

Or install from a checkout:

```console
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

The distribution was previously named `pyGdbToolkit`. The dashboard command is
now `silicore-dashboard` (formerly `pyGdbClient`), and its Python imports use
`silicore_dashboard` instead of `pyGdbClient`. The `pyGdbToolkit` and
`pyGdbServer` Python modules and the `pyGdbServer` command retain their names.
For an existing installation, uninstall the old distribution before installing
`silicore-toolkit`. The separate notice-only transition package in
[`migration/pygdbtoolkit`](migration/pygdbtoolkit/README.md) points users of
the old PyPI name to the new distribution; it does not install it automatically.

Follow the [quickstart](doc/quickstart.md) for GDB setup or the
server/client workflow. Adapt an [example configuration](doc/configuration-examples.md)
to your board and probe. Keep the server API on loopback unless protected by
appropriate network, TLS and authentication controls.

For a connected, stopped target without an SVD or firmware ELF, use
`memmap discover --verify` to collect identity and declared memory regions and
sample their endpoints. Confirmed fingerprints enrich the shared `SESSION`;
manufacturer baselines remain separate hypotheses. See the
[memory-mapping guide](doc/memmap.md) for confidence levels and safe probing limits.

## Agent-assisted audit

The dashboard can attach an LLM agent (GitHub Copilot, OpenAI-compatible
servers or an existing OpenCode V2 server) that uses the OCD,
GDB and toolkit commands to answer the auditor's natural-language requests.
Risky plans require explicit approval, and production data should only be
analysed with a local model on trusted equipment. See the
[LLM user guide](doc/llm-usage.md).

Optional, provider-independent skills can be enabled with `--llm-skills`;
the agent loads only the references it needs. The included `arm-cortex-m`,
`arm-cortex-m-memory-analysis`, `arm-cortex-m-reverse-engineering`,
`rtos-camelot` and `rtos-zephyr` skills, as well as custom skill
directories, are described in the
[LLM integration guide](doc/llm.md#skills).

The optional `silicore-toolkit[disassembly]` extra adds local Thumb disassembly
for explicitly selected code captures; see the [LLM user guide](doc/llm-usage.md).

## Run the tests with tox

```console
tox -e py312     # GDB-side toolkit and server tests, using a fake gdb module
tox -e client    # dashboard and LLM client tests, without GDB or a target
tox -e qemu      # opt-in functional tests with real QEMU/GDB, no physical probe
```

The two suites run in separate processes: the client suite rejects any import
of `gdb`, `pyGdbToolkit`, or `pyGdbServer`.
The separate [QEMU mode](doc/pygdbserver.md#qemu-hardware-free-targets-and-ci)
supports hardware-free CI with emulated STM32 targets; install QEMU and GDB
with embedded Python 3.12+ before running its dedicated functional suite.
For explicitly opted-in physical RTOS checks, use the
[Zephyr validation firmware and Camelot regression scenarios](doc/rtos-validation.md).
These reset/resume the selected board and require separately flashed matching images.

## Build the documentation with tox

The [user guide](doc/index.md) is generated from the Markdown sources in `doc/`.
Tox creates an isolated environment and installs the Python documentation
dependencies from the `dev` extra. From the repository root:

```console
python -m pip install tox
npm install --global @mermaid-js/mermaid-cli@11
tox -e docs
```

Node.js and the Mermaid CLI (`mmdc` on `PATH`, with its Puppeteer browser) are
required to render diagrams. The HTML includes local resources and works
offline; no web server is needed. Open `doc/_build/html/index.html` after the
build. The continuous, single-page guide is in `doc/_build/singlehtml/index.html`;
keep its accompanying resource directories.

To generate the PDF as well, install GNU Make, `latexmk`, pdfLaTeX and the TeX
packages required by Sphinx. On Debian/Ubuntu:

```console
sudo apt install make latexmk texlive-latex-recommended texlive-latex-extra texlive-fonts-recommended
tox -e docs,docs-pdf
```

The PDF is written to `doc/_build/latex/silicore-toolkit-user-guide.pdf`. Both tox
environments fail on documentation warnings and unresolved internal references.
These tools are build-only dependencies, not application runtime requirements.

See [documentation build details](doc/README.md) for browser configuration,
distribution archives and source-maintenance instructions. The guide contains
the command reference, configuration examples, troubleshooting and technical
appendices.

## Contributing and security

Contributions are welcome through issues and pull requests; see the
[contributing guide](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).
Report security vulnerabilities privately as described in the
[security policy](SECURITY.md), never through public issues.
silicore-toolkit is released under the [Apache-2.0 license](LICENSE).
