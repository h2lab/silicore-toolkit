<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# Architecture overview

This part of the guide describes the internals of each building block, for
developers and for readers who want to understand how the toolkit works. The
user-facing workflows are covered in the previous chapters; nothing here is
required for day-to-day use.

The project is organized as four cooperating blocks:

1. the **`pyGdbToolkit` Python module**, loaded inside GDB, which implements
   the inspection commands and the target-access services;
2. the **`pyGdbServer` supervisor**, which owns the OCD and GDB processes and
   exposes the session through a JSON-RPC API;
3. the **`silicore-dashboard` terminal client**, which renders the session
   and drives the API;
4. the **LLM integration**, which attaches a provider-neutral agent to the
   dashboard behind a local protection policy.

## The pyGdbToolkit module

`pyGdbToolkit` runs inside GDB's embedded Python. Importing the package
inside GDB registers the commands (`lscpu`, `dap`, `smp`, `memmap`, `svd`,
`fault_info`, `secscan`, `rtos`); outside GDB, the import only initializes
the host-safe package namespace, so the server and client can reuse the
shared contracts in `pyGdbToolkit.shared` without a debugger.

Commands do not talk to the target directly. They share a unified session
object that centralizes target access, caches discovery state and injects
architecture- and backend-specific services:

- [unified session](session.md) — data models, state slices, cache
  invalidation, multi-architecture support and dependency injection;
- [OCD backends and identification](ocd.md) — the backend hierarchy behind
  pyOCD, OpenOCD, J-Link and QEMU connections, and how targets are identified;
- [CMSIS-SVD providers](providers-svd.md) — the SVD data models, the
  candidate-matching engine and the public loading API.

Architecture-neutral commands dispatch architecture behavior through probe
and service registries rather than per-architecture branches; the additive
`arch` package hosts that migration. Each command reference chapter also
documents its internal workflow and extension points.

## The server and its JSON API

`pyGdbServer` supervises the complete stack in strict order: OCD process,
OCD GDB-port readiness, GDB with an MI3 adapter, target connection, toolkit
import, configured initialization, then the public API. A failed stage stops
everything. Logs of every process are captured in timestamped run
directories.

The public API is JSON-RPC 2.0 over WebSocket. It exposes command execution,
MI passthrough, target and core status, SVD inspection, diagnostics,
workspace file transfer, RTOS project transfer, log access and shutdown:

- [server JSON API](server-api.md) — protocol framing and the complete
  method reference;
- [server reference](pygdbserver.md) — process supervision, configuration
  and backend-specific setup.

## The dashboard architecture

`silicore-dashboard` is a Textual application connected to the server
through an asynchronous JSON-RPC client (`silicore_dashboard.rpc`). The
launcher (`cli.py`) parses options — including the optional LLM provider
selection — and starts the application (`app.py`), which renders the log,
output, state and peripheral panels and owns the command prompt.

Around the core application:

- `workspace.py` validates server-side filenames and implements the bounded
  `upload`/`download`/`ls`/`erase` transfers;
- `project.py` and `project_sources.py` implement the `project` command: they
  parse the project declaration locally, stage the manifest-declared
  artifacts through the [RTOS project RPCs](server-api.md#remote-rtos-projects)
  and record the software identity, and authorize build-declared Zephyr
  source roots explicitly;
- `audit.py` and `audit_report.py` collect the audit context, record audit
  dossiers and export the schema-validated report;
- `metrics.py` optionally appends agent performance records as JSON Lines.

The agent lifecycle is owned by `silicore_dashboard.llm.controller`
independently of Textual, so other front ends can reuse it.

### Threat assumptions

`silicore_audit.threat` defines RTOS security properties separately from
firmware observations. Camelot's Sentry kernel and Zephyr's kernel are
assumed trusted when constructing a model; this is not evidence that a
particular image is intact. Attacker controllability remains unknown unless
explicitly specified. An optional compromised-application scenario marks
declared applications as untrusted and attacker-controlled, but does not
identify or verify individual runtime tasks. Other components remain unknown.
Zephyr's kernel and application may share one ELF; the assumption does not
establish isolation.

The product journal can retain immutable numbered model revisions with
optimistic concurrency checks. This is an initial API, not yet dashboard
project management or a threat-aware assessment: existing findings and
campaigns are not yet bound to these revisions.

## LLM attachment model and access control

The LLM integration is provider-neutral: providers (GitHub Copilot,
OpenAI-compatible, OpenCode V2) only exchange conversations. They never
receive the RPC connection, the approval decision or the local store. Every
model-proposed call is validated against the tool catalogue, classified by a
deterministic local protection policy (`allow`, `require_approval`, `deny`)
and executed by a local gateway after any required auditor approval.
Observations are masked before disclosure and journaled locally.

[LLM integration contracts](llm.md) specifies the complete model: trust
boundaries, the target and audit context snapshots, the tool catalogue and
RPC gateway, the protection policy, auditor approval, the orchestrator and
its budgets, provider lifecycle, per-provider contracts, conversation
persistence, and masking and confidentiality limits.
