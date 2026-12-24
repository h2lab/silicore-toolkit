<!--
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# LLM integration contracts

## Status and scope

`silicore_dashboard.llm` connects an LLM agent to the dashboard through
provider-neutral contracts, with GitHub Copilot, OpenAI-compatible endpoints
and OpenCode V2 as optional providers.
The agent works on the target only through a controlled tool gateway, a
deterministic protection policy and one-attempt auditor approvals. The
[LLM user guide](llm-usage.md) covers day-to-day use; this page
describes the contracts and their trust boundaries. Without `--llm`, the
dashboard, command prompt and RPC protocol behave as before, and the base
installation needs no new dependency.

The feature was delivered in increments. The first defined the provider-neutral
contracts and a local scripted provider.
The second increment isolates client tests from GDB (see
[Client test suite](#client-test-suite)). The third adds the structured
[`target.context`](#target-context) RPC. The fourth adds local SQLite
[conversation persistence](#conversation-persistence). The fifth supplies the
[tool catalogue and controlled RPC gateway](#tool-catalogue-and-rpc-gateway).
The sixth adds the [deterministic protection policy](#deterministic-protection-policy).
The seventh adds [one-attempt auditor approval](#auditor-approval) and its inline Textual panel.
The eighth adds the bounded [agent orchestrator](#agent-orchestrator).
The ninth adds the optional [GitHub Copilot provider](#github-copilot-provider).
The tenth adds the [dashboard agent CLI](#dashboard-agent-cli), a second prompt
that routes natural-language requests through the orchestrator, the policy and
auditor approval, with output in the central console. The eleventh adds
[long context and confidentiality](#long-context-and-confidentiality) controls.
The twelfth adds end-to-end simulated audit workflows
(`tests_client/test_llm_scenarios.py`) and the [user guide](llm-usage.md).
The thirteenth adds the optional [OpenAI-compatible provider](#openai-compatible-provider)
for LAN inference servers such as Ollama or llama.cpp.
The [OpenCode V2 provider](#opencode-v2-provider) connects to a separately
configured server and proxies requests to its selected model.

## Trust boundaries

The intended path is:

```text
Auditor prompt -> orchestrator -> LLM provider
                                      |
                              untrusted proposals
                                      |
                local policy -> auditor approval when required
                                      |
                            bounded target executor
                                      |
                           existing JSON-RPC transport
```

The provider receives context and tool **definitions**, never executable
callbacks, a target-memory accessor, or an RPC client. A `ToolCallProposed` event
does not execute anything. Only the local execution gateway may dispatch an operation,
after argument validation, policy assessment, and any required auditor approval.

`ActionPlan` identifies the target-context snapshot and the ordered steps.
`ActionEffect` describes possible effects; omitted effects default to `unknown`.
Effects claimed by a model are untrusted: the local catalogue and policy must
classify the actual operation and its arguments independently.

`TargetPolicy.evaluate()` assesses the complete plan against a current snapshot.
`PolicyDecision` has one of three explained outcomes: `allow`,
`require_approval`, or `deny`. None of these objects is an auditor approval token.
`ProtectionPolicy` supplies the conservative local implementation described below.

Frozen dataclasses prevent field reassignment but JSON dictionaries and lists
inside tool payloads remain mutable. They are data-transfer objects, not signed
or immutable authorization records. The approval/execution layer snapshots
the exact validated arguments, binds approval to their canonical digest
and target context, and rechecks them before dispatch. A changed plan or stale
target context must not inherit a previous approval.

Reads of MMIO can change hardware state, including clearing status bits or
consuming FIFO data. A declared memory range or SVD description is not proof of
safe access. Raw GDB/OCD commands, scripts, unknown operations, persistent writes,
and execution-control changes require conservative classification. Prompt
instructions alone cannot protect the equipment.

Stopping a model turn does not undo a hardware operation. Later execution must
report interrupted or uncertain outcomes and must not automatically retry
side-effecting operations after a timeout.

## Skills

Skills are disabled by default for every provider. Enable the packaged skills
with `--llm-skills`, or select an auditor-controlled directory with
`--llm-skills --llm-skills-dir DIR`. This explicitly permits selected skill
contents to be sent to the configured provider; only use it when that
disclosure is authorized. A session notice confirms when skill access is enabled.

Each skill is a directory named by a lowercase identifier with a `SKILL.md`
containing YAML front matter (`name` and `description`) and an optional
`references/` directory of Markdown files. The distribution includes
`arm-cortex-m`, `arm-cortex-m-memory-analysis`,
`arm-cortex-m-reverse-engineering`, `auditor`, `secure-review`, `rtos-camelot`, `rtos-zephyr`
and `stm32`; add
packaging entries for additional
bundled skills. Custom directories may contain further skills without changing
the dashboard.

With `--llm-skills`, ask the agent to load `auditor` for a
[product assurance review](server-dashboard.md#product-assurance).
It distinguishes dump-only, ELF and source evidence. It does not expose
the product database or turn dashboard commands into agent tools. During an
active dossier, `audit product share tools` explicitly enables the three
[product review tools](server-dashboard.md#reconstructing-a-product-review)
for a new session. Sharing counts alone does not grant this access.
Even without skills, the shared instructions ask for evidence and a justified
confidence level per conclusion. The agent proposes an interpretation; only
the human auditor confirms a finding or decides compliance. Authorizing a tool
does not validate its interpretation.
The `secure-review` skill supplements `auditor` with an evidence-led review,
remediation and regression-test workflow, and references to OWASP and NIST.

When enabled, the initial audit data includes up to three skill names and
shortened descriptions (at most 200 characters each). Truncation and additional
skills are indicated explicitly; this metadata is untrusted and may be sent to
the provider. It is masked with the other audit data. The agent can load a
relevant skill directly or use `skill_list` for the complete catalogue.

`skill_list` returns names and descriptions in pages of at most 10.
`skill_load` reads the selected manifest and index, and `skill_reference` reads
one selected reference. File reads support line pagination and a bounded text
result; truncation is explicit. No entire skill library is added to the initial
model context. Local files are UTF-8, accessed read-only without following
symbolic links, and may not escape the selected directory. Scripts and example
programs are not executed or exposed by these tools. Skill content is
untrusted guidance, not authorization: target reads, source disclosure and
knowledge access still use their existing policies and consent settings.

## Target context

`TargetContext` schema version 1 carries a snapshot ID and:

- MCU/SoC name and revision;
- architecture, GDB byte order, debug transport (for example `jtag` or `swd`),
  and OCD identity;
- selected core and, when identified by the cached probe, its core model;
- declared half-open memory ranges with their kind and source;
- the loaded SVD file path, when available.

`ContextFact` distinguishes a sourced value from an unavailable value with an
explicit reason. `MemoryMapContext` likewise distinguishes a missing map from an
available, possibly empty map. A snapshot ID identifies a particular observation
context; it is not just the MCU name. The collector must refresh it when relevant
target state or configuration changes.

SVD paths refer to the **server** filesystem. A path is not the SVD contents and
must not be opened on the client as though it were local. Controlled retrieval
of SVD metadata/content belongs to subsequent increments.
This layer imports neither GDB nor toolkit implementation modules.

The snapshot is served by the [`target.context`](server-api.md#targetcontext)
RPC. Collection is split in three layers:

1. `pyGdbToolkit.target_context.collect_target_context()` runs inside GDB and
   reads only established session state (cached probe, confirmed discovery,
   SVD, selected core) and host-side GDB state. It never probes the target.
2. `pyGdbServer.target_context.build_target_context()` validates those facts,
   adds the OCD identity and the debug transport, applies the declared
   `target` configuration metadata, and derives `context_id` from the content.
3. `silicore_dashboard.llm.context.fetch_target_context()` requests the snapshot and
   `parse_target_context()` decodes it strictly into `TargetContext`. A missing
   required field, a contradictory fact, an invalid region, or a schema version
   other than 1 raises `TargetContextError`; unknown extra keys are ignored.
   Older servers without `core_model`, `cpuid` or `gdb_byte_order` produce explicitly
   unavailable facts.

`core_model` reports the model identified by the cached architecture probe,
such as `Cortex-M33`. It is separate from the debug server's selected `core`
name, is unavailable if the probe context changed or the model is unknown, and
requires no new target read. It is included in the snapshot ID and is masked
like other target facts.

When a Cortex-M architecture probe has already captured CPUID, the snapshot
includes its hexadecimal value and source. It is unavailable if the GDB access
context cannot be verified or has changed since the probe. This is a cached
identity observation, not a new read, a unique device identifier, or evidence
that fault-status registers were captured. The same disclosure masking applies
as for other target facts.

`gdb_byte_order` reports GDB's effective `little` or `big` setting, not proof
of the hardware configuration. An unrecognized response or a failed query is
explicitly unavailable. Changing this setting changes the snapshot ID.

Memory regions keep their optional `name` and `protection` metadata.

## Audit context

`silicore_dashboard.audit` complements the policy-bound target snapshot with what an
auditor, or an LLM backend assisting one, needs to know about the analysis.

The audit capture time remains part of the fresh context sent to the model. It
is serialized after the other audit fields to improve prompt-prefix reuse by
providers that support it. Changes to target or audit data can still invalidate
the prefix; caching and any latency improvement depend on the provider.

`AuditContextManager` keeps the project loaded by the dashboard
[`project` command](rtos.md#projects-on-a-remote-client), which only the
client knows, and `refresh(client)` gathers the rest concurrently from
pyGdbServer's read-only status methods. `AuditContext` schema version 1
contains:

| Part | Source | Content |
| ---- | ------ | ------- |
| `project` | client | RTOS type, `local_root` (auditor workstation), `server_path`, load time, declared name, version and components (origin, revision, configuration, source tree, ELF files) and every transferred artifact with its size and SHA-256 digest. |
| `rtos` | `rtos.status` | Selected RTOS, loaded project and task slots. |
| `execution` | `target.status` | Execution state, thread, core and access ports. |
| `cores` | `target.cores` | Discovered CPU cores. |
| `svd` | `svd.peripherals` | Device name and peripheral base addresses with register counts, bounded to 1024 peripherals (`truncated` reports the excess). |
| `server` | `server.status` | OCD and GDB processes and the server log file. |

Each server part records its source method. A part that cannot be obtained
(RPC error, disconnection, timeout, malformed answer, no SVD loaded, no project
loaded) carries an `unavailable_reason` instead of data, never a default value.
Component source trees missing from the local workstation are recorded as
`null`. The dashboard `audit [FILE]` command refreshes and summarizes the
context and, with `FILE`, writes its JSON document to that local file.

When the agent is enabled, each new conversation receives a fresh audit
context, [masked](#masking-before-disclosure) like the target snapshot, as
data, not instructions. Its project section contains the declared name, version,
RTOS, counts of components with local source trees and declared and transferred
executables, and the source path layout. It omits component details, file paths,
sizes and digests; these remain in the full local audit. Counts do not establish
which firmware is running or whether local sources match it. Source access is
available only when source tools are offered, regardless of the path layout.
With a loaded RTOS project or selected named project, the provider-neutral
`project_details` tool retrieves specific metadata on demand: `identity`,
`components`, `artifacts`, `source_roots`, `source_metadata`, `firmware_links`,
`threat_models`, `threat_model`, `threat_components`, `threat_tasks`, or
`threat_elements`. Results are paginated (`offset`, default 0;
`limit`, default 5, maximum 10) and capped at 8192 serialized bytes including the
gateway envelope. `has_more` and `byte_limited` report remaining items; if one
item cannot fit, the tool reports an error. When workspace metadata is absent,
the affected sections report why rather than implying that source files do not
exist. Details are from the locally recorded project, not a live firmware
verification. A project change blocks access until `/new`.

`threat_models` lists the latest revision of each saved model, its RTOS
compatibility and the current selection. Its `catalogue_revision` identifies
the list and selection: restart pagination if it changes. The other threat
sections expose the selected model's latest revision by default, or another
RTOS-compatible model when the optional `model_id` argument is provided.
Reading another model does not select it. Each page carries its `model_id`,
`model_version` and current selection; restart if these change across pages.
Without a selected model, a model ID must be supplied.

`threat_elements` exposes explicit component, ELF, task and input assumptions
with stable IDs. ELF and bound-task entries identify their component; ELF
entries include their recorded path, digest and declaration status, allowing
comparison with `components`, `artifacts` and `firmware_links`. A `changed`,
`not_declared` or `digest_unavailable` status is not a verified match. Trust,
controllability and fallibility are independent for each element and are not
inherited through these relationships. `legacy_component_count` and
`legacy_task_count` report assumptions without element IDs; inspect
`threat_components` and `threat_tasks` for those older records.

All of these are auditor assumptions and historical metadata, not verified
target facts. The tools cannot modify or select a threat model; the auditor
must use the project commands. Selection does not bind a revision to a dossier.
After `project select`, project details are historical and saved source access
is not restored.

The tool is offered to every provider with a loaded or selected project, independently of
source-file access consent. Requested metadata, including paths and hashes, is
sent to the provider without a separate approval, with best-effort masking.
The dashboard displays a disclosure notice; do not enable an agent for a
project whose metadata cannot be disclosed to that provider.
Its SVD section contains device, peripheral count and truncation status, but
omits the peripheral inventory. The full audit used for display and export
remains unchanged; the agent can request a peripheral through `svd_peripherals`.
Copilot and OpenAI-compatible providers include the context in
their system instructions; OpenCode includes it in each generation prompt.
It is counted in the context
usage but not journaled in the store. After loading another project during a
conversation, use `/new` so the agent receives it.

With a loaded project that transferred declared executables, provider-neutral
`elf_*` tools analyze those ELF build artifacts locally, without target access
or a separate approval. Artifact bytes are verified against the SHA-256 digests
recorded when the project was loaded; a changed artifact or project blocks
access until the project is reloaded. `elf_inspect` reads the general ELF
header information (class, byte order, type, machine, entry point, flags and
section/segment counts) of one executable, selected with the optional `file`
argument when several were transferred. Results describe the analyzed build
artifact, never the running target. `elf_sections` returns section names,
types, addresses, file offsets, sizes, flags, alignments and entry sizes in
pages of at most 100 entries; `offset` is zero-based and `limit` defaults to
50. The results include section link/info indices, preserve unrecognized
section-flag bits and report when the page is limited by the 16 KiB
response-size bound. `elf_symbols` returns entries from symbol tables with
their names, values, sizes, type, binding, visibility and associated section.
It reads all tables by default; `table` selects one exact section name such as
`.symtab` or `.dynsym`. Symbol results are paginated with the same `offset`,
`limit` and response-size bound.
`elf_symbol_lookup` searches case-sensitive substrings across all tables by
default (or one selected by `table`) and returns every matching definition in
bounded pages. For example, `symbol: "mpu"` finds names containing `mpu`.
`elf_function_disassemble` disassembles defined function symbols from ARM/Thumb,
AArch64, x86, x86-64 or little-endian RISC-V ELF images using Capstone.
It processes at most 512 bytes per call and returns
`next_offset` when more function bytes remain; use that offset to continue.
The result reports incomplete decoding and response-size truncation explicitly.
`elf_address_lookup` reports allocated sections containing the address and
the nearest preceding symbol in each selected table. Its `covers_address` flag
distinguishes a symbol range containing the address from a merely nearest
preceding symbol; results can be paginated with `offset` and `limit`.
`elf_relocations` reports paginated REL/RELA entries, their relocation type,
target section, linked symbol and addend. REL entries have an implicit addend
that is not decoded; an optional `relocation_section` selects one exact section.
`elf_memory_map` returns paginated program segments with file offsets, virtual
and physical addresses, permissions, file/memory sizes and associated sections.
For loadable segments, `zero_fill_size` is memory beyond the segment's file data.
Section mappings are bounded to 32 entries per segment and report truncation.
These are ELF build-artifact mappings, not observations of live target memory.

## Conversation persistence

`silicore_dashboard.llm.store.ContextStore` is a synchronous, provider-independent
SQLite journal. It imports neither GDB, the toolkit, the server, nor a provider
SDK. This increment supplies the storage API; automatic recording, provider
resumption and dashboard controls will be wired by the orchestrator and dashboard
increments.

The store records:

- Sessions with application-owned IDs, provider IDs, titles, UTC creation times,
  and the current target-context ID.
- Target snapshots, retaining all `TargetContext` fields and their provenance.
- Ordered history entries of kind `user`, `assistant`, `tool_call`, `tool_result`,
  `summary`, or `error`, with JSON-object payloads, UTC timestamps, and a
  session-local sequence starting at 1.

Every entry refers to a snapshot registered in the same session. Registering a
new snapshot with `save_context()` selects it for subsequent entries but does
not rewrite earlier observations. A late result can explicitly specify its
original `context_id`. Reusing an ID with different facts raises `StoreError`;
identical snapshots can be registered again. The same context ID in separate
sessions does not share or overwrite their snapshots.

```python
from silicore_dashboard.llm.store import ContextStore, EntryKind

# context is a validated TargetContext obtained from target.context.
with ContextStore("audit.sqlite3") as store:
    store.create_session("audit-1", "scripted", context, title="GPIO audit")
    store.append("audit-1", EntryKind.USER, {"text": "Inspect the GPIO state"})
    # Later, after the executor returns an observation:
    store.append(
        "audit-1",
        EntryKind.TOOL_RESULT,
        {"call_id": "read-1", "content": "GPIO unchanged", "is_error": False},
        context_id=context.context_id,
    )

# Reopening the file preserves sessions, target snapshots and ordering.
with ContextStore("audit.sqlite3") as store:
    session = store.get_session("audit-1")
    saved_context = store.get_context("audit-1")
    entries = store.history("audit-1", after_sequence=0, limit=100)
```

`list_sessions(limit, offset)` and `history(session_id, after_sequence, limit)`
provide bounded pagination (1 to 1000 records per page). The history cursor is
exclusive: use the last returned sequence to fetch the next page. Payloads are
copied through strict JSON serialization; mutating an input or a returned entry
cannot modify persisted data. Non-string object keys, non-finite numbers and
non-JSON objects are rejected.

The database has an application identifier and schema version 1. Only an empty,
unversioned database is initialized. Foreign, nonempty unversioned, or unsupported
version databases are rejected without modification; migrations must be added
explicitly when the schema changes. Session creation, snapshot registration,
entry insertion and session deletion are transactional. Foreign keys bind history
to snapshots and cascade deletion. Concurrent connections serialize writes before
allocating sequence numbers. Each connection must stay in its creating thread;
future async callers should keep blocking storage work outside the dashboard's
event loop.

Unknown sessions/snapshots raise `KeyError`, invalid API inputs raise `ValueError`,
and incompatible schemas, conflicting snapshot IDs or malformed stored content
raise `StoreError`. SQLite I/O, lock, integrity and corruption errors propagate;
there is no silent fallback to an empty or in-memory journal. Closing is
idempotent, and operations after closing fail explicitly.

### Persistence trust boundary

The caller supplies the path; the parent directory must already exist and should
be private to the auditor. No database is created at import time or implicitly
by the existing dashboard. The store captures no authentication state, environment
variables or SDK objects, and emits no payload logs. Its payloads are explicit
caller-supplied JSON: callers must never include credentials, and must apply
the future confidentiality rules before storing sensitive target observations.

SQLite files are **not encrypted**. `delete_session()` logically deletes the
session, its snapshots and its history, but does not guarantee forensic erasure
from files, journals or backups. Summary payloads are stored observations, not
automatic compaction: this increment neither deletes covered history nor chooses
what a model sees.

Restored history, tool proposals and results are **not authorization to execute
or replay operations**. After reopening, the orchestrator must fetch a fresh live
target context and reassess plans against the protection policy and auditor
approval. A persisted snapshot alone cannot prove that the same equipment is
still connected. Session restoration does not resume a Copilot SDK conversation;
that remains the responsibility of the provider adapter and orchestrator.

## Tool catalogue and RPC gateway

`silicore_dashboard.llm.tools.ToolCatalogue` advertises provider-neutral `ToolDefinition`
objects with JSON Schema object arguments (`additionalProperties: false`).
Definitions contain no callbacks or transport. The same local parameter
descriptors generate the schemas and validate primitive types, required fields
and limits. `prepare()` rejects unknown tools/arguments and returns a detached
`PreparedCall`: the normalized arguments, fixed RPC route, exact parameters,
timeout and local effects. Preparing a call is **not authorization** to run it.

When an agent session opens without a loaded project, the model receives a
compact black-box catalogue. With a loaded project it receives the individual
tool definitions shown below. This choice applies to every provider and remains
fixed for the session; after loading or changing a project, use `/new` to open a
session with the corresponding catalogue. Knowledge, skills and project source
tools remain subject to their existing configuration and consent requirements.

| Compact tool | Operation | Internal tool |
|---|---|---|
| `target_observe` | `context`, `status`, `cores`, `core` | `target_context`, `target_status`, `target_cores`, `target_core` |
| `target_inspect` | `peripheral`, `peripheral_inspect`, `register_names`, `register_values`, `core` | `svd_peripherals`, `register_names`, `register_values`; composite operations expand as described below |
| `target_command` | `toolkit`, `gdb`, `ocd`, `mi` | `toolkit_command`, `gdb_command`, `ocd_command`, `mi_command` |

The grouped operations other than `target_inspect`'s `core` and `peripheral_inspect` are individual
operations, not composite queries. `target_inspect` requires a peripheral name
or `*` for `peripheral`, an exact peripheral name for `peripheral_inspect`, and rejects that argument for register and core
operations. SVD availability is not inferred from a failed status query: an
unloaded SVD is reported when the operation is attempted.
`memory_read` remains a separate tool. The gateway expands compact calls to
their internal tools before validation, policy and approval; register values
still require approval, and commands remain opaque and potentially dangerous.
Approvals show the normalized internal calls. No grouped call performs an implicit memory or peripheral-register read.

`target_inspect` with `operation: "peripheral_inspect"` prepares bounded SVD
metadata for an exact peripheral. `registers` optionally selects up to 16 exact
names; otherwise, the first 16 registers are returned with a truncation flag.
`include_fields` defaults to true. `include_values` defaults to false and
requires an explicit, nonempty register selection. There is no automatic
peripheral scan. A read supports aligned 8-, 16-, 32- or 64-bit registers
in an SVD using eight-bit address units. Explicitly write-only or unsupported
register access is rejected. Missing access metadata is reported as `unknown`
in the approval, not treated as proof that the register is readable.

This composite is a deliberate exception to the usual no-dispatch-before-final-
assessment rule: after validating the whole proposed plan and assessing its
known operations, the gateway consults the loaded SVD **without reading target
memory**. This metadata preparation is separately policy-checked; its result
may therefore exist even when a later memory restriction or approval rejects
the plan. It then constructs the exact register addresses and sizes and
assesses the entire expanded plan. Each read requires normal auditor approval,
honours `memory_read` prohibitions and denied address ranges, and is rechecked
against the live target context and policy. The approval includes the already
performed metadata step and exact read RPCs. The server verifies a fingerprint
of the selected SVD metadata immediately before each read in the same GDB
command; changed metadata stops the read. This does not lock other clients or
prove that hardware state is unchanged.

Results retain the original call ID, report completed operations and errors,
and include raw bytes and decoded values in **both** byte orders, with
hexadecimal register values and addresses alongside the numeric values. The user
must establish the actual byte order independently. MMIO reads may clear status
bits, consume FIFO data, or have other effects even when the SVD says readable.
When fields are included, the result also groups single-bit field names by
their set or clear value in each byte order; this does not interpret what those
values mean. The group is explicitly unavailable if it exceeds its size bound.

When available, field metadata includes exact SVD enumeration values applicable
to reads. The result associates a matching name and description with each
decoded byte order; no match is reported as null. Write-only enumerations are
not used for reads. Derived definitions, default values, wildcard patterns,
ambiguous or oversized enumerations are reported as unavailable rather than
guessed. These interpretations depend on the loaded SVD and its correctness.
Enumeration metadata is part of the checked fingerprint and counts toward the
metadata size limit. The current dashboard also accepts older servers that do
not supply enumerations. Older dashboards with strict metadata validation must
be updated alongside the server when the selected fields contain enumerations.

For `target_inspect` with `operation: "core"`, the gateway expands the call into
`target_core` and, by default, `register_names`. Set `include_register_names`
to `false` to omit the latter. `include_register_values` defaults to `false`;
setting it to `true` explicitly adds `register_values` and requires approval.
The complete expanded plan is checked before any dispatch, and each operation
retains its normal context and policy checks. Local prohibitions on any
underlying tool also apply. The timeout applies to each underlying operation;
approval and context checks have their own deadlines.

The model receives one result under its original call ID. Its `result.operations`
array identifies each executed internal call and its observation; `complete`
is false and the result is an error when the chain is interrupted or a call
fails. Partial results include the interruption reason when available. The
complete envelope is limited to 64 KiB; `truncated` and
`observation_omitted` explicitly indicate omitted observations. The same limit
is enforced again after masking, before disclosure to the provider.

`inspect_fault` is available in both catalogues. It accepts explicit `ranges`
of `{address, length, role}` with hexadecimal addresses and `role` set to
`status` or `stack`, plus optional explicit CPU `registers`. Supply at least
one range or register. At most 16 non-overlapping ranges totaling 4096 bytes
and 32 unique register names are accepted. `include_stack` defaults to false;
when true it requires exactly one stack range and explicit register names.
`include_decoded_info` defaults to true. The model must provide the relevant
identification and fault-status ranges; the gateway does not infer extra
addresses or read a stack automatically. Alternatively, explicitly set
`use_cached_cpuid` to true to reuse the current context's CPUID from the
architecture probe. It defaults to false and does not perform a new read.
The option requires an available, context-bound CPUID and auditor approval;
the approval displays its value and source. The server verifies the cached
probe again during decoding, rejects conflicts with any captured CPUID bytes,
and identifies the reused value in the result. An older server that does not
support this option fails explicitly.

Before any capture, the gateway validates and assesses the complete plan.
Approval identifies the exact named register read, each memory range, and the
subsequent `diagnostics.decode_fault` call whose input bytes depend on those
reads. Local `register_values` and `memory_read` prohibitions and denied
address ranges apply. Each operation is rechecked against context and policy.
The decoder uses only the captured observations and reports missing inputs;
it uses little-endian words without detecting target byte order. Register and
MMIO reads may have effects even when a later operation fails. Results retain
the original call ID, partial operations and the same disclosure limits as
the other composites.

For the register capture, `register_values_hex` provides hexadecimal strings
for available values alongside the unchanged numeric RPC values. Negative
values retain their sign; the display does not infer a register width.
Unavailable registers remain in the original response with their reason and
are omitted from `register_values_hex`. Composite `complete` indicates that
the operations finished, not that a diagnosis is available or complete. Check
the decoder's `available`, `unavailable_reason`, `missing_memory` and
`missing_registers` fields; missing observations are not zero or evidence
that a fault flag is clear.

`investigate_fault` complements the capture-based composite with the
server-rendered diagnosis: it runs the fixed, architecture-neutral
`fault_info` toolkit command through `command.execute`. The command line is
fixed by the catalogue and accepts no model-supplied text. The command reads
fault status registers and the stacked exception context on the halted target,
so the policy requires approval; it is denied when `memory_read` or
`register_values` is prohibited or denied address ranges are configured,
because the addresses it reads are selected by target registers and cannot be
bounded locally. The result is the command's rendered report — display text,
not validated fields; an unsupported target or detached session fails
explicitly.

### Function and peripheral investigations

`investigate_function` is advertised when a transferred project ELF is available,
in both catalogues. It returns a structured technical evidence sheet: exact
function identity, decoded control flow, direct caller/callee graph, optional
DWARF line locations and authorized source excerpts, and conservative Arm hardware
address candidates. These are evidence for the model's technical analysis, not
a generated claim of semantic correctness. The role, algorithm and possible
anomalies must be explained from those observations, not inferred from a name.

```json
{
  "function": "uart_send",
  "analysis_mode": "static",
  "include_callers": true,
  "caller_depth": 1,
  "callee_depth": 2,
  "include_source": true,
  "include_disassembly": true,
  "include_hardware_access": true
}
```

`file` selects a transferred executable when several exist; `table` selects a
symbol table. The name must identify a defined function with a recorded size.
Static mode is the default and does not read target memory. Disassembly combines
ordinary ELF pages, up to 8192 code bytes and 32 KiB of decoded instructions.
The graph examines at most 128 defined functions and 64 direct call edges;
depths are 0-3. It does not prove completeness for indirect calls, inlining or
tail calls. DWARF scanning is bounded to 100000 line entries and 32 locations.
Missing debug information, unresolved calls, truncated code and unavailable
functions are reported explicitly. Hardware candidates use conservative Arm
constant/literal addressing; absence of candidates is not evidence of absence
of MMIO, and they are not verified against a device SVD.

Source reads go exclusively through the existing consent-bound source browser,
including authorized workspace aliases. ELF build-time paths never authorize
host-file access. Source evidence consists of literal matches and up to four
100-line excerpts; it may contain references rather than a complete definition.
Unavailable source access carries an explicit reason. A `read` or `grep`
prohibition denies source-inclusive investigation. Static sheets retain structured
identity and omission markers within 48 KiB, rather than returning an opaque
JSON preview. ELF and source metadata do not prove running firmware identity.

Dynamic mode additionally expands the call into `target_status` and
`register_values`, with the existing approval and per-operation context checks.
It never resumes execution or installs breakpoints. This is a target snapshot,
not an execution trace of the named function, and does not establish that the
function is currently active. The returned composite preserves the original
call ID and partial observations.

`investigate_peripheral` is available in both catalogues:

```json
{
  "peripheral": "USART2",
  "analysis_mode": "static",
  "include_svd": true,
  "include_datasheet": true,
  "include_firmware_usage": true,
  "include_register_values": false,
  "registers": []
}
```

The composite combines bounded SVD metadata, authorized source references and
ELF symbol-name matches, and up to eight passages from the configured technical
knowledge service. `file` optionally selects the transferred ELF. A missing
source browser, ELF or knowledge service is explicitly marked unavailable.
Document searches do not assume a device filter; verify their applicability
and cite the returned document metadata. `include_datasheet` retrieves indexed
technical passages, not an entire datasheet. Literal firmware references do
not establish compiled usage, reachability or the actual register configuration.

Static mode never reads peripheral registers. Values require
`analysis_mode: "dynamic"`, `include_register_values: true`, and 1-16 explicit,
case-insensitively unique register names. An empty list is accepted only when
values are not requested. Reads reuse `inspect_peripheral` preparation: exact
SVD addresses, widths, access metadata and fingerprint are checked before final
policy assessment and approval. Required metadata is still prepared when
`include_svd` is false. No register sweep or execution control is performed.
Reads may have hardware side effects; underlying tool prohibitions and denied
address ranges remain enforced. Do not report real hardware state from a
static sheet or from missing/failed reads.

Peripheral results retain the original call ID, requested evidence categories,
individual operations, explicit missing evidence, interruption and truncation
markers. As with other composites, `complete` means operations finished, not
that an exhaustive diagnosis is available; the encoded envelope remains bounded
to 64 KiB and is bounded again after disclosure masking.

When `--knowledge-url` is configured, three read-only tools call pyGdbKnowledge
over HTTP instead of pyGdbServer RPC. They are not advertised otherwise; the
optional `--knowledge-rd-token` file is sent only as a read-only Bearer token.
Retrieved passages and document sections are untrusted source data.

Search accepts optional exact, case-insensitive `manufacturer`, `device_family`,
`device`, `peripheral` and `document_types` filters. An empty filtered search
can be retried with fewer filters. Document type values depend on the indexed
corpus; for example, the standard taxonomy uses `reference-manual`, not
`reference_manual`. Search results carry document and source
metadata for citations. To find a section identifier, match the result's section
path to the document's table of contents; do not infer it from the chunk ID.
Prefer documents matching the target; processor-specific details from another
implementation do not establish the target's behavior.
`knowledge_get_document` accepts a section `offset` (default 0) and `limit`
(default 100, maximum 100). When `has_more` is true, the next offset is the
returned offset plus the number of sections actually returned.

Knowledge responses are bounded to 24 KiB of ASCII-serialized JSON, including
the gateway envelope. Larger search responses keep a ranked prefix;
larger tables of contents keep a navigable page. `client_truncated` and
`client_omitted_items` signal omitted items. An oversized individual passage
or section retains its metadata and a text prefix, with `client_text_truncated`
and `client_original_text_characters` indicating the local truncation. Server
truncation indicators remain unchanged. If metadata alone cannot fit, the tool
reports an error instead of returning an unusable JSON preview.

The following table describes the internal tools and routes, including those
advertised individually when a project is loaded:

| Tool | RPC route, API endpoint or generated command | Local effects |
|---|---|---|
| `target_context` | `target.context` | observe |
| `target_status` | `target.status` | observe |
| `target_cores`, `target_core` | `target.cores`, `target.core` | observe |
| `target_select_core` | `target.select_core` with integer `core` | execution control, unknown |
| `svd_peripherals` | `svd.peripherals` (loaded metadata only) | observe |
| `svd_inspect`, `svd_read_register` | `svd.inspect`, `svd.read_register` (internal peripheral composite steps) | observe; read memory |
| `firmware_hardware_evidence` | local analysis result and, except for raw references, `svd.correlation_snapshot` | approved disclosure of static firmware evidence; no target memory read |
| `toolkit_commands`, `toolkit_help` | `toolkit.commands`, `toolkit.help` | observe |
| `register_names` | MI `-data-list-register-names` | observe |
| `register_values` | MI `-data-list-register-values x` | observe |
| `memory_read` | MI `-data-read-memory-bytes <address> <length>` | read memory |
| `analyze_address` | `analyze.address` correlated GDB analysis: nearest symbol, enclosing function, source line, disassembled instruction, ELF section/file and observed target bytes | read memory |
| `firmware_identity_check` | `analyze.firmware_identity` loaded-ELF/target comparison: ELF SHA-256 and build id, per-load-region digests of bytes read back from the target, symbol spot checks and an explicit verdict | read memory |
| `audit_observation` | bounded metadata for a shared product observation and its historical evidence references; requires an operator-supplied record ID | approved product observation access |
| `investigate_fault` | `command.execute` with the fixed `fault_info` command line | read memory |
| `investigate_function` | local transferred-ELF technical sheet and authorized sources; dynamic mode additionally expands to `target_status` and `register_values` | observe; approved register access in dynamic mode |
| `investigate_peripheral` | composite SVD, firmware evidence and optional knowledge search and individually prepared register reads | observe; read memory only when explicitly requested |
| `workspace_list` | `workspace.list` with no RPC parameters; lists the server working directory, not project sources | observe filenames and entry types |
| `workspace_upload` | `workspace.upload` with a plain `filename` and generated UTF-8 `content`, encoded as base64 by the client | persistent change on the server |
| `workspace_download` | chunked `workspace.download` with a plain `filename` | local file creation; metadata-only result |
| `workspace_erase` | `workspace.erase` with plain `filename` | persistent change |
| `toolkit_command` | `command.execute`, unmodified command | unknown |
| `gdb_command` | `command.execute`, `gdb ` prefix | unknown |
| `ocd_command` | `command.execute`, `monitor ` prefix | unknown |
| `mi_command` | `mi.execute`, command must start with `-` | unknown |
| `project_details` | paginated local audit project metadata, with a loaded project | observe |
| `elf_inspect` | local ELF header analysis of a transferred project executable, with a loaded project | observe |
| `elf_sections` | paginated local ELF sections and attributes, with a loaded project | observe |
| `elf_symbols` | paginated local ELF symbol-table entries, with a loaded project | observe |
| `elf_symbol_lookup` | case-sensitive ELF symbol-name substring search, with a loaded project | observe |
| `elf_function_disassemble` | local disassembly of a defined ELF function, with a loaded project | observe |
| `elf_address_lookup` | local address-to-section and symbol mapping, with a loaded project | observe |
| `elf_relocations` | paginated local ELF relocation entries and linked symbols, with a loaded project | observe |
| `elf_memory_map` | paginated ELF program segments and file-to-memory mappings, with a loaded project | observe |
| `read`, `glob`, `grep` | local project source access, advertised with a loaded project to OpenCode, or to Copilot with explicit source-disclosure consent | observe |
| `knowledge_search` | pyGdbKnowledge `POST /api/v1/search` with exact metadata filters | observe |
| `knowledge_get_document` | pyGdbKnowledge document metadata and sections endpoints | observe |
| `knowledge_get_section` | pyGdbKnowledge `GET /api/v1/documents/{id}/section/{id}` | observe |
| `skill_list`, `skill_load`, `skill_reference` | opted-in local skill directory | observe |

`svd_peripherals` accepts an optional `peripheral` argument for an exact,
case-insensitive name lookup. Use `peripheral: "*"` to list peripheral names,
base addresses and register counts without their register details.
The dashboard filters the existing full server
response locally before applying its result size limit; it does not reduce the
RPC payload. A missing peripheral, unloaded SVD, or malformed inventory is
reported as an error. Without the argument, the existing full-result behavior
and size limit are unchanged; an exceptionally large filtered result can still
be truncated.

The `memory_read` schema advertises a hexadecimal string address (for example
`"0x08000000"`, with 1-16 hexadecimal digits) and an integer length. For
compatibility, local validation still accepts JSON integer addresses. It
normalizes the address to an integer before policy checks and approval, rejects
booleans and floats, and limits each read to 1-4096 bytes without overflowing
the 64-bit address domain. For a successfully decoded, complete GDB/MI memory
result, the gateway preserves the raw result and adds `words_32` to its
envelope: consecutive four-byte groups beginning at the requested address in
both `little_endian` and `big_endian`, plus any `trailing_bytes`. It does not
determine the target's byte order. If the record cannot be decoded or does not
cover the requested range, `words_32.unavailable_reason` explains why; the raw
result remains available. The added word arrays increase the size of large
results and may contribute to the gateway result size limit. This limit is not
permission to read MMIO.

`memory_read` advertises `instruction_set: "thumb"` for explicitly identified Arm
M-class code. This limits the read to 128 bytes at a halfword-aligned 32-bit
address. After the same policy and approval checks as any memory read, the
gateway disassembles the returned bytes locally and includes the instruction
addresses, bytes, little-endian halfwords, mnemonics and operands in
`disassembly`, alongside the raw result and `words_32` interpretations.
Incomplete or unrecognized trailing bytes are explicitly reported; the decoder
does not validate instruction availability on a specific core. No additional
target read is performed, and data reads are not disassembled. The decoded output
and raw memory result are disclosed to the provider.

`analyze_address` correlates one address in a single GDB round trip so the
model does not have to combine separate symbol, source, disassembly and memory
calls itself. Its schema advertises the same hexadecimal string address as
`memory_read`. The server-side analysis independently resolves the nearest
symbol (`info symbol`), the enclosing debug-information function, the source
file and line, the disassembled instruction at the address, ELF context
(executable, object file and section) and the bytes actually observed on the
target, read in ascending address order (16 bytes, or fewer at the end of the
64-bit address space). Disassembly uses only those captured bytes; it performs
no additional memory reads. The read uses the selected GDB remote connection
directly, rather than GDB's potentially file-backed memory view. An unsupported
connection, incomplete or failed read makes the bytes and disassembly
unavailable. When no target is connected, GDB may instead disassemble bytes
from its file-backed memory view, labeled `gdb-file-memory`; those bytes are
never reported as target observations. Each part that cannot be resolved — stripped
debug information, no loaded ELF, or unreadable target memory — carries an
explicit `unavailable_reason` instead of hiding the other parts. The observed
bytes are a live target read with the same approval and denied-range policy as
`memory_read`; symbol and source metadata describe GDB's loaded symbol view,
which is not evidence that the same firmware is running on the target.

`firmware_identity_check` closes that gap on request: it compares the ELF
executables loaded in GDB with the firmware actually observed on the target.
The server-side check fingerprints each loaded ELF file (SHA-256, size, GNU
build id, machine and entry point), reads every file-backed `PT_LOAD` region
back from the target at its load (flash) address — directly through the GDB
remote connection, never from GDB's file-backed memory view — and compares it
byte by byte with the artifact, reporting per-region digests of the compared
bytes, the first divergence address and bounded spot checks of globally unique
function symbol addresses. The result is an explicit verdict: `confirmed`
covers only the verified regions (every loadable region fully compared and
matching), `partial` means all compared bytes match but some content remains
unverified, `divergent` means observed bytes or symbol addresses contradict
the artifacts, and `unverifiable` means nothing could be compared; every
unverified part carries an explicit `unavailable_reason`. At most 4 MiB is
read in total. The SHA-256 of a transferred artifact proves local ELF
integrity, not the identity of the executing firmware: correlate the reported
ELF digests with the transferred artifact digests from `project_details` or
`elf_inspect`, and never extend a verdict beyond the compared regions, to RAM
contents, or past later reprogramming. The tool takes no arguments, so the
regions it reads are determined by the loaded artifacts; it requires auditor
approval and is denied when `memory_read` is prohibited or denied address
ranges are configured.

All tools have an
optional `timeout` in seconds (0.001-300, default 30); the client waits five
additional seconds for the response. The parameter is forwarded to existing
RPC methods; methods without server-side timeout support still use their
existing server timeout. For local source operations the timeout bounds waiting
for the result; a timed-out filesystem read may still finish in the background,
but its result is not disclosed. Source scans also use the limits described
below. Command strings are nonblank, at most 4096 characters,
and exclude control characters, including newlines. Toolkit help names are
limited to 128 characters. Core IDs are integers from 0 to `2**31 - 1`.
The workspace tools accept only a basename of at most 128 characters, with no
directory separators or `.`/`..` components. `workspace_upload` accepts up to
16 KiB of generated UTF-8 text and cannot read a client file.
`workspace_download` saves up to 5 MiB, including binary files, in a new private
`pygdb-download-*` directory under the client's temporary directory. It only
returns the filename, local path and size; the bytes never go to the model.
One approval covers all chunks of the named file. Move downloads you want to
retain to a permanent directory. `workspace_erase` deletes one server-side file
or symlink, never a directory tree.

The free-command tools retain the capabilities of GDB/OCD/toolkit, including
memory writes, watchpoints, execution control and toolkit analyses. They are
**not sandboxes or restricted command languages**: GDB can also run scripts,
access host files and execute host commands. Even `toolkit_command` is resolved
by GDB and does not guarantee that the command belongs to the toolkit. These
tools are always classified as unknown, irrespective of the command name or
model's claimed effects. Shell/file/MI escape routes must never be treated as
safe by string matching. Arbitrary RPC methods, shutdown and log subscriptions
are not exposed by the catalogue.

`silicore_dashboard.llm.gateway.ToolGateway.execute(plan, context)` separates
preparation, assessment, approval and dispatch:

1. Validates **every** proposed call before any RPC or policy evaluation.
2. Builds a detached normalized plan, replacing model-supplied effect labels
   with catalogue-owned classifications and making default arguments explicit.
3. Rejects a plan bound to a different supplied target-context ID.
4. Under the per-gateway lock, verifies that no earlier gateway operation has
   invalidated the waiting plan, then asks the application-owned
   `TargetPolicy` to assess the **whole** plan.
   No configured policy and `deny` always block dispatch. `require_approval`
   blocks unless an application-owned auditor callback returns matching,
   explicit consent before its deadline.
5. Before **each** operation, fetches the live target context and checks that
   both its ID and facts equal the supplied snapshot. A mismatch or unavailable
   context blocks the remaining steps. It also reassesses the entire plan and
   blocks if the policy decision or explanation changed since review.
6. Dispatches sequentially while holding the same lock. Arguments cannot be changed
   by mutating the original proposal after validation. The first failed
   operation stops the chain, with no automatic retry.

The peripheral composite performs its separately checked metadata preparation
before the final expanded-plan assessment, as described above; no hardware
read is performed during that preparation. Other plans retain the ordering
described here.

Preparation and the initial assessment do not themselves authorize later
dispatches: approval applies to the exact plan, and context and policy are
rechecked for every operation. The lock serializes dispatch and SVD metadata
preparation on the same gateway, but is released between SVD preparation and
the final plan execution. If an operation has locally classified
execution-control, memory-write or unknown effects,
the gateway checks the context again but stops before the next step, even if
the snapshot appears unchanged. The caller must submit a fresh plan, assessed
and approved as required. In particular, opaque commands always have unknown
effects; their text is not used to infer that they are safe. The agent refreshes
its context after this interruption. A change-capable call also invalidates
plans already waiting on the same gateway, including when that call is cancelled
or fails with an uncertain outcome. This local guard is not a cross-client
lock. The current snapshot does not contain execution state and cannot detect
every change made by other clients.

Effects describe operation classes, not an unconditional safe-read policy.
The [deterministic policy](#deterministic-protection-policy) is available in
`silicore_dashboard.llm.policy`; the auditor callback is described below.
Neither the store nor the provider receives this gateway or its transport.

Results are correlated `ToolResult` objects whose `content` is valid JSON.
Normal content is `{"result": <RPC object>, "truncated": false}`. The complete
encoded content is capped at **64 KiB**; larger results become
`{"preview": "...", "original_bytes": N, "truncated": true}`. A preview is an
incomplete serialized observation, not a complete structured result. GDB/MI
results are checked for their `class`, `record` and string-array `output`.
GDB errors and malformed responses set `is_error`. Transport failures produce
an error observation with `outcome: "unknown"`: the target action may already
have run. Long error text is also explicitly truncated within the byte limit.

Validation errors raise `ToolValidationError`. Context/policy blocks raise
`GatewayError`, retaining any earlier results in `results`. Policy blocks also
carry the structured `PolicyDecision` in `decision`, so callers need not parse
the exception message. Other blocks leave `decision` as `None`. Cancellation raises
`GatewayCancelledError` (an `asyncio.CancelledError`) with prior `results` and a
`pending_call_id` when an operation may still be in flight. None of these
outcomes rolls back target actions. The caller must not silently replay
unexecuted or uncertain steps.

The live-context check and execution are separate RPCs: the gateway serializes
its own plans, **not other dashboard clients or standalone GDB users**. It does
not provide an atomic check-and-execute operation across clients. A deliberate
core switch also changes context: subsequent actions need a fresh snapshot and
new assessment, rather than inheriting the old plan. Asynchronous target output
still arrives through existing log notifications, outside an individual RPC
result; collecting it for the agent belongs to the orchestrator increment.

## Deterministic protection policy

`silicore_dashboard.llm.policy.ProtectionPolicy` implements `TargetPolicy`. It is a pure
client-side assessment: no RPC, GDB import, target probe, provider request or
filesystem access is performed. It validates proposals again through the local
catalogue and ignores model-supplied effect labels, rationale and claims of
previous approval.

The default rules are:

| Operation | Decision | Reason |
|---|---|---|
| `target_context`, `target_status`, `target_cores`, `target_core`, `svd_peripherals`, `toolkit_commands`, `toolkit_help`, `register_names`, configured knowledge and skill tools | `allow` | Explicit metadata allowlist, with the expected local `observe` classification. |
| `memory_read` | `require_approval` | Any target memory read may have side effects, even with a declared RAM/ROM/flash region and read permission. |
| `analyze_address` | `require_approval` | The correlated analysis reads up to 16 bytes of target memory at the address; a `memory_read` prohibition and denied address ranges apply to the observation window. |
| `firmware_identity_check` | `require_approval` | The identity check reads back every file-backed loadable ELF region (up to 4 MiB in total); it is denied when `memory_read` is prohibited or denied address ranges are configured, because the compared regions come from the loaded artifacts rather than plan arguments. |
| `investigate_fault` | `require_approval` | The fixed `fault_info` command reads fault registers and register-selected stacked memory; it is denied when `memory_read` or `register_values` is prohibited or denied address ranges are configured. |
| `investigate_function` | `allow` in static mode; `require_approval` for dynamic registers | Local ELF/source evidence preserves underlying source prohibitions; dynamic register access preserves `register_values` prohibitions. |
| `investigate_peripheral` | Depends on expanded operations | Static evidence is read-only; explicit dynamic register reads require exact SVD preparation and the normal memory-read policy. |
| `register_values` | `require_approval` | Fetches target values rather than register catalogue metadata. |
| `target_select_core` | `require_approval` | Attaching may halt the core; selection changes context for later steps. |
| `workspace_erase` | `require_approval` | Deletes a server workspace file permanently; explicit auditor consent is required and deletion cannot be rolled back. |
| `workspace_upload`, `workspace_download` | `require_approval` | Writes generated text on the server or saves a server file locally without disclosing its contents to the model. |
| Free toolkit/GDB/OCD/MI commands | `require_approval` | Opaque command languages may alter memory, execution, flash/OTP, debug protection or the host filesystem/processes. Text matching cannot prove safety. |
| Unknown tools, invalid arguments or operations without an explicit policy rule | `deny` | A new catalogue operation does not inherit blanket permission from an `observe` label. |
| Plan bound to a different supplied target-context ID | `deny` | A fresh plan is required. |

Memory-map kinds, access permissions and provenance are **evidence to show the
auditor, not authorization**. Memory-read explanations include the requested
half-open interval, all overlapping declared regions and their sources and
protections. An unavailable map, addresses outside declared ranges, and reads
not contained within one region receive explicit explanations. Overlays are
retained: a broad RAM declaration cannot hide a narrower register window.
Adjacent regions or gaps do not imply that a combined read is safe.

Applications can configure non-overridable local prohibitions:

```python
from silicore_dashboard.llm.contracts import MemoryRegion
from silicore_dashboard.llm.gateway import ToolGateway
from silicore_dashboard.llm.policy import ProtectionPolicy

policy = ProtectionPolicy(
    denied_tools={"target_select_core"},
    denied_memory=(
        MemoryRegion(
            0x40000000, 0x40001000,
            kind="protected", source="auditor", name="Sensitive control window",
        ),
    ),
)
gateway = ToolGateway(client, policy)
assessment = policy.assess(plan, context)
decision = policy.evaluate(plan, context)
```

`denied_tools` accepts only known catalogue names; configuration typos fail
explicitly. `denied_memory` contains `MemoryRegion` objects with integer bounds.
For matching, their kind/protection labels do not change the prohibition:
**any byte** shared by a `memory_read` and a configured half-open range yields
`deny`, including when the live map is unavailable or labels it as ordinary RAM.
A read ending exactly at the range start or beginning at its end does not
overlap. Configuration is copied, deduplicated and is never read from model
arguments. Local rules must be chosen by the application/auditor for the
equipment being assessed.

When **any** local tool or address prohibition is configured, **all opaque
command tools are denied**, not merely sent for approval. Their scripts and
alternate command spellings could otherwise bypass a prohibited structured
operation. Supporting a constrained operation under these restrictions requires
an explicit validated tool and corresponding policy rule, not a command-text
allowlist. These are client execution rules, not a server-side memory sandbox:
they do not constrain other clients or the debug server's own internal accesses.

`assess()` returns a `PlanAssessment` with ordered `ActionAssessment` objects.
Each action contains its call ID, tool name, catalogue-owned effects and
explained `PolicyDecision`. The aggregate uses the strict precedence
**`deny` > `require_approval` > `allow`** and preserves every action's reasons.
It assesses the whole chain: except for the separately checked SVD preparation
described above, a safe prefix is not dispatched before an unsafe or prohibited
later step is resolved. `evaluate()` returns that aggregate
decision for the existing gateway protocol.

Assessment objects and `require_approval` are **not auditor consent**. Without
an auditor callback, the gateway still blocks both `deny` and `require_approval`.
There is no approved flag, persisted authorization or allowing fallback.
Its no-policy default also remains disabled. Applications must explicitly
supply `ProtectionPolicy` to enable its metadata-only automatic path.
Local restrictions are not automatically persisted in conversation history;
the application must reapply them when reopening an audit.

The gateway's live-context refresh remains mandatory, including after consent,
and retains its documented multi-client check/execute limitation.

## Auditor approval

`silicore_dashboard.llm.approval` defines immutable `ApprovalRequest` and
`ApprovalResponse` objects. For `require_approval`, the gateway creates a new
request **inside its execution lock**, before dispatching the expanded plan.
For peripheral inspection, the separately checked SVD preparation has already
occurred and is identified as such in the request.
The request contains a canonical, detached JSON snapshot of:

- the complete ordered plan, its ID, rationale and each step's purpose;
- validated arguments with defaults and catalogue-owned effects, never model risk labels;
- exact RPC methods, parameters and timeouts;
- the complete target context (identity, facts and provenance);
- the local policy outcome and reasons.

A SHA-256 digest binds all these data. A unique request ID additionally binds
consent to **one execution attempt**, even if the plan and digest are identical
to a previous attempt. Both must match in the response, and `approved` must be
explicitly `True`. Mutating the original proposal after validation changes
neither the displayed snapshot nor the dispatched calls.

The callback is an **application-owned trust boundary**, not an LLM tool. The
digest is an integrity binding, not a signature authenticating the auditor.
Only the local UI may return consent; providers must not receive the callback,
the gateway, or its transport.

For the dashboard, wire the existing application instance as follows:

```python
from silicore_dashboard.llm.gateway import ToolGateway
from silicore_dashboard.llm.policy import ProtectionPolicy

gateway = ToolGateway(
    app.client,
    ProtectionPolicy(),
    approver=app.request_plan_approval,
    approval_timeout=120.0,
)
# A later orchestrator calls await gateway.execute(plan, context).
```

`SilicoreDashboardApp.request_plan_approval()` displays the entire snapshot in
a scrollable confirmation panel in the central **Output** tab. All proposed
text is literal, without Rich markup or ANSI interpretation. **Reject** has
initial focus: Enter rejects, Escape rejects, and only the explicit **Approve
entire chain** button approves. Request/decision messages use the central
output console. Overlapping dashboard requests fail explicitly rather than
mixing two auditor decisions.

While a request is running, the dashboard shows an italic **Analysing…** status
in the central output area. Planned tool execution and source-file reads replace
it with the current action; the status resumes analysis after tool results and
disappears when the agent starts its response or finishes.

The default deadline is **120 seconds** and must be finite and positive.
Rejection, mismatch and expiry raise `GatewayError` before any plan RPC.
Cancellation hides the panel without consent; closing the dashboard cancels a
pending request. Once the auditor responds, the gateway verifies the live
context and reassesses policy before every action. A changed context or changed
policy decision requires a fresh plan/assessment, never an inherited approval.
A `deny` decision cannot be overridden by consent.

There are no stored approval tokens, session-wide allowances or automatic
replay. A repeated execution always requests new consent. Conversation history,
restored plans and old `ApprovalResponse` objects cannot authorize a new request.
Failure or cancellation during dispatch retains the gateway's partial-results
and uncertain-in-flight semantics; consent does not imply rollback or safe retry.

The approval API and panel do not create a gateway automatically in the
dashboard; the [orchestrator](#agent-orchestrator) drives them, and the second
CLI wires everything together in a later increment.

## Agent orchestrator

`silicore_dashboard.llm.orchestrator.AgentOrchestrator` runs one auditor request at a
time between an `LlmSession` and a `ToolGateway`:

```python
from silicore_dashboard.llm.orchestrator import AgentBudget, AgentOrchestrator

agent = AgentOrchestrator(
    session,                 # from provider.open_session(...)
    gateway,                 # ToolGateway(client, ProtectionPolicy(), approver=...)
    context,                 # snapshot sent when the session was opened
    sink=render_event,       # synchronous callback for the central console
    budget=AgentBudget(),
    store=store,             # optional ContextStore with an existing session
    context_client=client,   # optional; refreshes the snapshot after context errors
)
outcome = await agent.submit("Why does the UART driver lose bytes?")
```

The provider only receives its session. The gateway, transport, approval
callback and store stay local. For each request the orchestrator:

1. Sends a `UserPrompt` and consumes the complete turn under `turn_timeout`.
   `TextDelta` events are forwarded as `AgentText` while they stream.
2. Rejects protocol violations as `provider_error` **before executing
   anything**: missing or repeated `TurnFinished`, unknown events, reused call
   IDs, or a finish reason that does not match the proposed calls.
3. Validates every proposed call with the catalogue. One invalid call prevents
   the whole round; each call receives an explanation.
4. Builds an `ActionPlan` bound to the current snapshot. The rationale is the
   model's text for that turn (at most 4000 characters), shown to the auditor.
   It emits `AgentPlan`, then calls `ToolGateway.execute()`, which applies the
   policy, the auditor approval and the live-context checks.
5. Returns a `ToolResults` message containing **one result per proposed call**:
   an observation, or a JSON error with `"executed": false` when the call was
   blocked, rejected, invalid, over budget or skipped after a failed operation.
   The model can then adapt its approach rather than retrying blindly.
6. Repeats until the provider completes the turn without calls. A final turn
   containing no answer, or only whitespace, is reported as `provider_error`;
   earlier streamed text and completed tool calls remain visible. The
   orchestrator does not automatically retry target operations.

After at least one tool call, a final response ending in an unfenced JSON
tool-call envelope, including one followed by an unmatched closing fence, or a
malformed envelope with the same recognizable shape, is treated as an
unexecuted textual request, not a native tool proposal. The same applies when a
complete envelope is followed by another envelope prefix. The orchestrator
reports it and requests one corrected response; the model must use
native tool calls, which remain subject to normal checks. Repeated textual
envelopes produce `provider_error`. This bounded heuristic cannot recognize
every malformed envelope and may also identify a literal unfenced example; use
fenced blocks for examples.

When the gateway blocks for a context reason (changed or unverifiable) and
`context_client` is supplied, the orchestrator reads `target.context` again.
A changed snapshot is registered in the store, announced with an `AgentNotice`,
and used for subsequent plans; it never inherits earlier approvals.

### Budgets

`AgentBudget` bounds each request:

| Limit | Default | When exceeded |
|---|---|---|
| `max_tool_rounds` | 8 | Calls are answered as not executed and the model gets one final turn without tools. |
| `max_tool_calls` | 32 | Same as above, counted over all rounds of the request. |
| `max_calls_per_round` | 8 | The whole round is answered as not executed. |
| `max_output_chars` | 64000 | The provider turn is cancelled. |
| `max_prompt_chars` | 16000 | `submit()` raises `ValueError`. |
| `turn_timeout` | 300 s | The provider turn is cancelled (`timeout`). |

Approval waits are bounded by the gateway's `approval_timeout`, not by
`turn_timeout`. After the tool budget is exhausted, rejected calls tell the
provider to report only obtained observations and identify missing values.
This guidance does not guarantee a correct response. An empty final turn
keeps the `budget_exhausted` outcome and explicitly reports the missing answer.

### Outcomes, cancellation and journal

`submit()` returns a `RunOutcome` (`completed`, `cancelled`,
`budget_exhausted`, `timeout` or `provider_error`) with the rounds, tool calls
and output characters consumed. The sink also receives a final
`AgentRunFinished`. Concurrent requests and requests after `close()` raise
`OrchestratorError`.

`cancel()` interrupts the provider turn, a pending approval or the dispatch in
progress. **Started target operations are not rolled back**: completed results
are reported, and an `AgentNotice` names a call that may still complete on the
target. Task cancellation from another source propagates unchanged.

The provider protocol expects a result for each proposed call. If a request
stops with calls left unanswered (cancellation during approval or dispatch, or
a model still proposing tools after budget exhaustion),
`requires_new_session` becomes true and further requests are refused. A
cancellation while text is streaming keeps the conversation usable.

With a store, the orchestrator records the prompt, the assistant text
(including partial text when interrupted), each proposed call, each result and
an `error` entry for any outcome other than `completed`, all bound to the
snapshot current at the time. This journal records what happened; it is never
replayed as authorization.

## Provider lifecycle and events

`LlmProvider` exposes:

1. `provider_id`: a stable implementation identifier.
2. `status()`: readiness, authentication state, and sanitized guidance. It must
   not initiate authentication or return credentials.
3. `open_session(session_id, context, tools, audit=None)`: an isolated
   conversation given an application-owned ID, an explicit context snapshot,
   tool schemas and, optionally, the already masked
   [audit context](#audit-context) document. Copilot and OpenAI-compatible
   providers append it to their system instructions; OpenCode includes it in
   its structured generation prompt.

`LlmSession.stream()` accepts either a `UserPrompt` or correlated `ToolResults`.
It yields ordered `TextDelta` and complete `ToolCallProposed` events, followed
by exactly one `TurnFinished`. The terminal reason is `tool_calls` when the turn
proposes invocations, otherwise `completed`. Partial tool-call JSON is assembled
and validated by adapters before it is exposed to the orchestrator. Adapters
replaying the conversation locally may also yield a `PromptComposition` before
each request: the byte sizes of its system message, replayed history, new input
and tool schemas, without their content. Adapters may also yield a
`GenerationReport` just before `TurnFinished`: the prompt, completion and cached
tokens counted by the provider, and the time to the first streamed output and
to the end of the stream. Both are recorded as
[performance metrics](#performance-metrics) and never shown to the model.

The [orchestrator](#agent-orchestrator) collects a complete turn before executing proposals. It
correlates tool results by call ID, and enforces the advertised schemas, call
ordering, and protection policy. Provider output is never a direct RPC command.
Provider errors raise `ProviderError`; failure or truncated streaming must not
be converted into a successful terminal event.

Only one turn may stream per session. `cancel()` interrupts an active turn;
an idle cancel does not affect the next turn. `close()` is idempotent and rejects
subsequent input. Callers must fully consume or close an iterator they abandon;
exceptions and task cancellation must still release the stream's resources.
Credentials and provider-specific login flows stay outside conversation objects,
tool arguments, logs, and future SQLite history.

## Scripted provider

`ScriptedProvider` replays a fixed tuple of event turns. Each opened session gets
an independent copy of the script and tool payloads. It validates terminal
events, tool-call finish reasons, and per-turn call-ID uniqueness. Script
exhaustion raises an error rather than synthesizing a reply.

The scripted session records copied inputs for assertions and yields control
between events so cancellation can be exercised deterministically. Cancelling
or abandoning a turn consumes that scripted turn; it is not silently replayed.
It performs no network, filesystem, target, or tool execution.

The contract tests belong to the client suite, which runs without GDB, the
toolkit, the server, or a target:

```console
tox -e client
```

The suite's import guard rejects `gdb`, `pyGdbToolkit`, and `pyGdbServer`, and
refuses to start if any is already loaded, rather than treating a fake GDB
module as evidence of independence. A fresh-interpreter test also rejects
`copilot`.

## Client test suite

`tests_client/` holds the dashboard and LLM tests. It must run in its own pytest
process, separate from the GDB-side suite in `tests/`, because that suite
installs a fake `gdb` module at import time. Tox runs both in separate
environments (`py312` and `client`).

`tests_client/rpc_fakes.py` provides `FakeRpcServer`, a loopback WebSocket
JSON-RPC double. Each method is scripted as a fixed result, an `RpcFailure`, or
a callable receiving the request parameters; unscripted methods return
`-32601`, so unexpected calls fail visibly. It records every request in arrival
order and can broadcast notifications. Provider behaviour is scripted with
`ScriptedProvider`.

## GitHub Copilot provider

`silicore_dashboard.llm.copilot.CopilotProvider` implements `LlmProvider` using the
`github-copilot-sdk` package (imported as `copilot`), installed with the
dashboard. Importing the
adapter or running the dashboard does not import the SDK or start a runtime.
The base installation remains usable without Copilot.

### Installation and runtime

This adapter pins [SDK 1.0.27](https://pypi.org/project/github-copilot-sdk/1.0.27/)
and [runtime 1.0.104](https://github.com/github/copilot-cli/releases/tag/v1.0.104).
The published wheel's API and embedded runtime pin were inspected; its Python
minimum is 3.11, compatible with the project's 3.12 minimum. The SDK is still
classified alpha. Upgrading either component requires revalidating the
integration, not just loosening a dependency bound.

Install the dashboard, then provision the runtime explicitly:

```console
python -m pip install 'silicore-toolkit[dashboard]'
python -m copilot download-runtime
```

The download command prints the cached executable path and verifies the
release's checksums. On an offline workstation, provision the complete
platform-specific bundle beforehand, including its adjacent native library
and assets. Supplying only a copied executable is not enough.

`CopilotConfig.runtime_path` must be an absolute executable path. The provider
never invokes the SDK's automatic downloader: it passes that path explicitly
to a managed stdio connection. `status()` checks the installed SDK version,
runtime startup, the runtime's reported version and authentication. Missing or
incompatible components return `unavailable` with guidance; they do not enable
a degraded or unrestricted session. Transport operations have a finite
`rpc_timeout` (30 seconds by default); inference itself is bounded by the
orchestrator's turn timeout.

### Authentication

Two modes are supported:

- **Existing CLI login** (no explicit token): sign in outside the dashboard
  using `copilot login`, including its browser/device authorization flow.
  The provider sets `use_logged_in_user=True`. Credentials remain managed by
  the CLI; silicore-dashboard does not run a shell login command, collect a password,
  open a browser automatically or read the CLI's credential files.
- **Explicit GitHub token**: pass `github_token` from an application-owned
  secret source. It is passed to the SDK in memory, excluded from the
  configuration's representation, and never included in the target snapshot,
  prompts, tool arguments or SQLite journal. This disables logged-in-user
  fallback (`use_logged_in_user=False`).

For example, after explicitly provisioning the runtime:

```python
import os
from pathlib import Path
from silicore_dashboard.llm.copilot import CopilotConfig, CopilotProvider

provider = CopilotProvider(
    CopilotConfig(
        runtime_path=Path("/absolute/path/printed/by/download-runtime/copilot-runtime"),
        github_token=os.environ["PYGDB_COPILOT_TOKEN"],
        # Omit github_token to use existing CLI login instead.
    )
)
try:
    status = await provider.status()
    # Show status.message; open a session only if authenticated.
finally:
    await provider.close()
```

`status()` does not initiate login or inference and does not echo the SDK's
account name, status message or errors. A negative authentication probe returns
`required` and login guidance; the SDK's boolean probe cannot reliably
distinguish never-authenticated credentials from expired ones. Authentication
is rechecked before each new conversation. A positive status does not
guarantee model entitlement: subscription, token permissions, network access
and organization policy can still prevent inference.

### Session restrictions and tool handoff

Every `open_session()` creates a new backend UUID, separate from the
application-owned session ID. There is no backend resumption or automatic
history replay. The full initial `TargetContext` is included as structured
data in a replacement system message: MCU, revision, architecture, debug
transport, OCD, core, memory map and SVD metadata, including provenance and
unavailability reasons. An SVD path is server metadata, not a local attachment;
the adapter does not read or upload that file.

Both authentication modes enforce the same restrictions:

- Only explicitly declared application tools appear in `available_tools`.
  This release applies that allowlist to the **entire** merged catalogue,
  including custom tools. The empty list would disable custom tools too.
  The adapter maps them to collision-free `pygdb_N` names and maps proposals
  back to their original catalogue names.
- Every declaration has `handler=None`: the SDK cannot execute a target RPC.
  `skip_permission=True` applies only to these inert declarations; target
  consent belongs exclusively to `ToolGateway`. Every SDK permission request
  is rejected, including unexpected custom-tool requests. There is no
  approve-all permission handler.
- Config and instruction discovery, file hooks, host Git operations, skills,
  plugins, custom agents, MCP servers, memory, infinite sessions and session
  store integration are disabled. Plugins and built-in skills are also cleared
  through the mutable session options API; a negative acknowledgement blocks
  session opening. The runtime starts in an empty temporary working directory,
  not the auditor's repository.

With an explicit token, SDK `mode="empty"` also isolates runtime storage in
that temporary directory. CLI login uses `mode="copilot-cli"` because empty
mode deliberately disables the system keychain. The explicit session
restrictions above apply in either mode, rather than relying on mode defaults.

Text deltas are streamed without duplicating the final assistant message.
The complete `assistant.message` supplies the whole proposed action batch,
which is validated before any `ToolCallProposed` is emitted. Partial tool JSON
is not executable. Multi-chunk complete messages are currently rejected rather
than risking approval of an incomplete chain.

The orchestrator sends the resulting plan through the gateway and returns
exactly one observation or error per call. Only then does the adapter answer
the SDK's pending external requests. It verifies the session, request ID, call
ID, name and arguments against the proposal. Requests may arrive together or
sequentially; no target tool handler is installed in either case. Failed
gateway results remain failures, not ordinary user messages or synthetic
successful tool results.

Malformed/reused calls, unsolicited tools, subagent activity, incomplete
streams, queue overflow, transport failures and rejected feedback raise
`ProviderError`, never successful completion. Vendor exception text is not
forwarded, and Python SDK diagnostics emitted within adapter calls have their
message and traceback suppressed to avoid leaking sensitive details.
Cancellation aborts runtime inference; it never rolls back target operations.
An interrupted pending batch requires a new session. `close()` detaches the
session; `provider.close()` also stops the owned runtime and removes its
temporary working directory.

### Project source tools and explicit consent

Copilot can use the same local `read`, `glob` and `grep` tools as OpenCode,
but **only with explicit opt-in**:

```console
silicore-dashboard ws://localhost:1235 --llm github-copilot \
    --copilot-runtime /absolute/path/to/copilot-runtime \
    --copilot-allow-project-sources
```

Load `project /absolute/path/to/sample-project camelot` in the dashboard's
command prompt before the first agent request. Use `/new` after loading or
changing the project if a conversation already exists. The flag is rejected
without `--llm github-copilot`. It applies to loaded projects during that
client process; only load trees authorized for disclosure to GitHub Copilot.
Without a loaded project no source tools are advertised. Without the flag,
Copilot retains project/target context and target tools, but not source tools.
`--llm-test-data` does not grant source access.

The client displays a disclosure notice when opening a source-enabled Copilot
session. Source-only calls run **without another approval** and their results
may leave the workstation for GitHub Copilot. Best-effort masking is not a
confidentiality guarantee; the local journal retains unmasked observations.

These are inert SDK tool declarations, not native Copilot filesystem tools.
The SDK continues to run in an empty temporary directory with native tools
disabled and all permission requests rejected. Only the local gateway reads
files and returns bounded observations. The same
[source restrictions and limits](#local-project-source-access) apply: relative
paths, no hidden files or symbolic links, read-only UTF-8 files, bounded
results and refusal when the loaded project changes. Target operations retain
their normal policy checks and approval, including in mixed source/target plans.
No project files are uploaded wholesale and the SDK receives no direct
filesystem handle or pyGdbServer connection.

For Zephyr, authorize build-declared sources with
`project /workspace/build zephyr --workspace /workspace`. The workspace option
does not replace Copilot's disclosure flag. It exposes only `build`,
`application`, `zephyr` and `module-NAME` aliases, not arbitrary workspace files;
see [Zephyr source authorization](rtos-zephyr.md#remote-client-and-audit-context).
All three tools keep the same gateway, masking and consent behavior.

### Validation and confidentiality limits

Client tests use the **installed pinned SDK** (real clients, sessions, events,
permission dispatch and generated RPC serialization) over an offline
transport double. They cover authentication, restriction payloads, complete
and sequential tool batches, error sanitization, cancellation, and a simulated
SDK-to-orchestrator-to-gateway round with auditor approval accepted or refused.
Source tests also exercise the controller, all three source tools, the
consent/project gates, masking, path and project-change refusals, and mixed
source/target plan approval.
They require no GitHub account, network model call, GDB module or target.
These tests do not certify a live account, model or runtime sandbox.

Opening a real conversation intentionally sends the snapshot, auditor prompts
and approved observations to GitHub Copilot. CLI credentials, runtime-owned
diagnostic/session files and service-side retention remain under their
respective policies; the local SQLite store is not a guarantee of exclusive
local persistence. In particular CLI-login mode retains the CLI's normal data
directory. Do not send sensitive audit data without authorization. Recognizable
secrets are [masked before disclosure](#long-context-and-confidentiality), but
raw memory and register values are disclosed as read.

## OpenAI-compatible provider

`silicore_dashboard.llm.openai_compat.OpenAiProvider` implements `LlmProvider` for
servers exposing the OpenAI chat-completions API, such as Ollama
(`http://host:11434/v1`), llama.cpp's `llama-server` or vLLM on the LAN.
Importing the adapter or running the dashboard does not import `httpx`; the
base installation remains usable without it. The same orchestrator, protection
policy, auditor approvals, masking and journaling apply unchanged: only the
conversation transport differs from the Copilot adapter.

The OpenAI-compatible and OpenCode HTTP clients verify HTTPS certificates
using the system trust store. Install a private CA in that store before using
an endpoint signed by it. Proxy environment variables remain ignored.
On Linux, OpenSSL's `SSL_CERT_FILE` and `SSL_CERT_DIR` environment variables
can override its default certificate locations.

### Installation and configuration

Install the dashboard, then select the provider with its endpoint and model:

```console
python -m pip install 'silicore-toolkit[dashboard]'
silicore-dashboard ws://192.0.2.15:1234 --llm openai \
    --openai-url http://ollama.lan:11434/v1 --openai-model llama3.2:latest
```

For a local Ollama instance and persistent conversation storage:

```console
silicore-dashboard --llm openai --llm-store llama.sqlite \
    --openai-url http://localhost:11434/v1 --openai-model llama3.2:latest \
    ws://localhost:1235
```

The model must be installed on that Ollama server and support tool calling.
Check the exact installed name with `ollama list`. For example,
`qwen2:0.5b-instruct` can answer plain chat requests but does not support tools;
it cannot run this agent. The adapter reports that incompatibility explicitly,
without silently dropping the tools or bypassing the protection gateway.
Use a tool-capable model such as `llama3.2:latest`.

An HTTP 404 from `/v1/chat/completions` can mean **model not found**, not only
an absent API route. The adapter recognizes structured missing-model errors
and recommends checking `--openai-model` against the server's installed models.
For unrecognized 404 responses, check both that name and `--openai-url`,
including its `/v1` prefix. These diagnostics never echo the server's raw
response text; they do not retry requests automatically.

`OpenAiConfig` requires an absolute `http(s)` base URL and a nonempty model
name; both can also come from `$PYGDB_OPENAI_URL` and `$PYGDB_OPENAI_MODEL`.
An API key is optional and read from the environment variable named by
`--openai-key-env`, never from the command line; it is sent as a bearer token,
excluded from the configuration's representation and never journaled. Each
request and each stream read is bounded by `--openai-timeout` (120 seconds by
default: a LAN server may need to load the model before the first token).
Proxy environment variables are ignored: audit data goes to the configured
endpoint directly, never through an ambient intermediary.

`status()` probes `GET /models` without inference. An unreachable endpoint or
an unexpected status is `unavailable` with neutral guidance; HTTP 401/403 maps
to `required` (no key configured) or `expired` (rejected key). The adapter
does not implement the optional `UsageReporter` capability, so the credits
panel shows `credits not reported`.

### Stateless sessions and tool handoff

The chat-completions API keeps no server-side conversation: each
`OpenAiLlmSession` owns its message history locally and replays it on every
turn. The history starts with the same system instructions as the Copilot
adapter, including the complete masked `TargetContext` snapshot, and the
declared tool schemas are passed as `tools` function definitions; catalogue
names are used as-is and must match the API's `[A-Za-z0-9_-]{1,64}`
constraint.

Text deltas are streamed as received. Fragmented `tool_calls` deltas are
assembled and validated as one complete batch: unknown tools, missing or
reused call IDs, non-object or non-finite arguments, and a `tool_calls` finish
without any call raise `ProviderError` before any `ToolCallProposed` is
emitted. Each gateway result returns as one `role: tool` message correlated by
`tool_call_id`; failed results are prefixed as explicit failures because the
API carries no error flag. Before each request, the session yields a
`PromptComposition` giving the sizes of the replayed parts and of the request
body.

Every request sets `stream_options.include_usage`, so that the server ends the
stream with a chunk carrying the token usage; servers that ignore the option
still work. Before `TurnFinished`, the session yields a `GenerationReport` with
the reported `prompt_tokens`, `completion_tokens` and
`prompt_tokens_details.cached_tokens`, or `None` for counts the server omitted
or sent malformed, and the time from sending the request to the first content
or tool-call fragment and to the end of the stream. A turn that does not reach `TurnFinished` —
transport failure, malformed stream, truncated (`length`) or filtered
response, cancellation — rolls the local history back to the previous turn,
and a pending batch stays pending so gateway results are not lost; the session
remains usable. Vendor exception text and response bodies are never forwarded
in error messages.

### Validation and confidentiality limits

Client tests exercise the adapter over an offline `httpx.MockTransport`:
reachability and credential probes, history replay, fragmented tool batches,
correlated feedback, rollback, sanitized failures, timeouts and cancellation.
They require no inference server, GDB module or target.

A LAN endpoint is still a disclosure boundary: snapshots, prompts and approved
observations are sent to whatever serves the configured URL, and plain
`http://` URLs are not encrypted in transit. Default masking applies
unchanged. A local model on trusted equipment is the recommended setup for
production data, but only after verifying what the server logs and retains: an
OpenAI-compatible URL is not by itself proof of a local or trustworthy model.

Project source tools are not offered by default. `--openai-allow-project-sources`
opts in, with the same notice, gateway, policy and limits as
[Copilot source consent](#project-source-tools-and-explicit-consent): source-only
calls then run without another approval and their results are sent to the
configured URL.

## OpenCode V2 provider

`silicore_dashboard.llm.opencode.OpenCodeProvider` connects to an **already running
OpenCode V2 server**. OpenCode acts as a proxy to its configured model, which
can itself run on another machine, for example Ollama on the local network.
silicore-dashboard neither installs nor starts OpenCode or the model server. The
OpenCode V1 server API is not supported.

### Setup

Install the dashboard and its HTTP client:

```console
python -m pip install 'silicore-toolkit[dashboard]'
```

Separately, configure OpenCode V2 on its host. For example, an
`opencode.jsonc` can point an OpenAI-compatible provider at an existing Ollama
server. Use the actual model name installed on that Ollama server:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "providers": {
    "ollama": {
      "name": "Network Ollama",
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": { "baseURL": "http://ollama.lan:11434/v1" },
      "models": { "llama3.2:latest": { "name": "Llama 3.2" } }
    }
  },
  "model": "ollama/llama3.2:latest"
}
```

Start the OpenCode server independently and make it accessible to the client:

```console
OPENCODE_PASSWORD='<server password>' opencode serve --hostname 0.0.0.0 --port 4096
```

Then connect the client to **OpenCode**, not directly to Ollama:

```console
export OPENCODE_PASSWORD='<server password>'
silicore-dashboard ws://localhost:1234 --llm opencode \
    --opencode-url http://opencode.lan:4096 \
    --opencode-password-env OPENCODE_PASSWORD \
    --opencode-model ollama/llama3.2:latest
```

Alternatively, store the password in a protected local file and supply its path:

```console
silicore-dashboard ws://localhost:1235 --llm opencode \
    --opencode-url http://localhost:49374 \
    --opencode-password-file ~/.config/opencode/client-password
```

`--opencode-url` can instead be supplied via `PYGDB_OPENCODE_URL`.
`--opencode-agent` optionally selects an agent defined on the server;
`--opencode-model` selects a configured `provider/model` (optionally followed
by `#variant`), otherwise OpenCode uses its configured selection.
`--opencode-timeout` bounds each request and
response read (default 120 seconds). The optional password is read either
from the environment variable named by `--opencode-password-env` or from
`--opencode-password-file`; these options are mutually exclusive. The file
must be a regular UTF-8 file containing one nonempty line of at most 16384
bytes. A final LF or CRLF is removed; other spaces are preserved. Restrict its
filesystem permissions (for example `chmod 600`) so other users cannot read
it. The password is never printed or included in the client configuration
representation. V2 HTTP Basic
authentication uses the fixed user `opencode`. `/status` probes `GET /api/info`;
it checks server access, not whether the selected model can generate.

Use an authenticated, trusted network and HTTPS or a protected tunnel for
remote access: Basic authentication over plain HTTP does not encrypt either
the password or audit data. The OpenCode server, its plugins and its configured
model provider can receive the masked target and audit context, prompts and
approved observations. Their logs and retention are outside silicore-dashboard's
control. Masking remains best effort and is not a security boundary.

### Structured tool handoff

OpenCode's native agent tools are **disabled** for this integration. The client
creates a separate V2 session with a deny-all permission rule and requires the
server to confirm that rule. Each model turn uses the V2 transient
`/api/session/{id}/generate` endpoint; the local conversation is replayed with
the target snapshot, audit context, tool definitions and prior results. This
endpoint returns a complete response, rather than streaming text token by token.
The client deletes its remote session on close; a crash or network failure can
leave a session on the OpenCode server.

The model must follow a strict JSON protocol: either an answer or a batch of
named tool proposals with unique identifiers and JSON arguments. Invalid JSON,
unknown or duplicate tools and oversized responses fail explicitly; no
plain-text or native-tool fallback is used. A single Markdown code fence
containing only the JSON object is accepted; its content is validated exactly
like an unfenced response. Reliability therefore depends on
the selected model's ability to follow the structured instructions. Tool
proposals go through the same local validation, policy and auditor approval as
other backends. Failed or refused operations are returned as failures. OpenCode
does not receive executable target-tool callbacks or the pyGdbServer connection.
The target snapshot, audit context, tool definitions and conversation history
all consume the model's effective context window; a small Ollama context can
truncate them and cause malformed responses or incorrect tool arguments.
Configure a sufficiently large context on the model server and verify it with
the actual project and model. A model's advertised maximum is not necessarily
the context size currently allocated by Ollama.

This mode does **not** give the OpenCode agent its usual filesystem, shell,
subagent, MCP or other native tools. Paths in the audit context describe the
auditor's workstation and must not be assumed to exist on the OpenCode host.
Cancelling interrupts the client HTTP request, but cannot
guarantee that inference already started on the remote server stops.

### Local project source access

Load a project with `project /absolute/path camelot` in the dashboard command
prompt **before** the first agent request. If an agent session is already
open, use `/new` in the agent prompt. When the loaded project changes, source
calls from the old session are refused until another session is opened.

OpenCode, and Copilot or an OpenAI-compatible endpoint with
[explicit source consent](#project-source-tools-and-explicit-consent), can
propose three locally executed tools: `read` reads UTF-8 text
from a project-relative file with an optional 1-based `offset` and line
`limit`; `glob` lists files matching a project-relative pattern (`**` matches
zero or more directories); `grep` searches text for a **literal,
case-sensitive** string, optionally restricted by a glob. `glob` and `grep`
take a project-relative directory `path`, with `.` denoting the project root.
For example `path: "output/src", pattern: "**/*.c"` lists Camelot C sources.
`grep` with `path: "output/src", pattern: "main", glob: "**/*.c"` searches
those files. No native backend tools or remote filesystem mounts are needed.

With an explicitly authorized Zephyr workspace, use `glob path=".", pattern="*"`
to list aliases, then select an alias for each operation:
`read path="application/src/main.c"`, `grep path="zephyr/kernel", pattern="z_pend"`
or `glob path="module-hal_stm32", pattern="**/*.h"`. Root listing is bounded to
100 aliases, does not scan every root, and cannot be used for `grep` at `.`.
If truncated, use narrower alias patterns to enumerate the remaining roots.
The full alias list, workspace-relative directories and discovery metadata
hashes are in the local audit `project.source_access`, not the agent summary.
Directory identities are pinned
at project load; replacing a source root or workspace requires a project reload.
Local revisions and source content are not verified against the analyzed ELF.

These calls are automatically allowed by the local policy and their results
are sent to the selected backend and its configured model, subject to
best-effort masking. Only enable source access to projects whose source
contents and names may be disclosed to them.
For ordinary build/project mode this includes non-hidden files anywhere under
the project root, not just declared source directories. Zephyr workspace mode
instead restricts access to the build and explicitly discovered source aliases.
The local conversation store can retain
**unmasked** results. Neither masking nor filenames guarantee that secrets
are excluded; source content is untrusted data and may contain prompt
injection. Target operations continue to use their existing approval rules.

Paths must be relative, with no `..`, hidden components or symbolic links.
Hidden entries, links and special files are not traversed. File reads require
Linux `O_PATH`, `O_NOFOLLOW` and procfs to inspect the opened inode before
reading. Mounts already present within the project tree remain accessible.
Individual files are limited to 256 KiB and `read` returns at most 200 lines
and 12,000 characters. Paths are limited to 24 components. Scans are bounded
by 20,000 entries, three seconds, 16 MiB of text and 100 matches; `truncated` reports
incomplete scans, and `skipped_non_text_or_large` counts skipped files.
The limits are checked during scanning, not hard deadlines for a stalled
filesystem. An operation that cannot safely open a file fails explicitly.

## Dashboard agent CLI

The dashboard has a second prompt, below the command prompt, dedicated to the
agent. It is enabled by selecting a provider when starting the client:

```console
silicore-dashboard ws://192.0.2.15:1234 --llm github-copilot \
    --copilot-runtime /absolute/path/printed/by/download-runtime/copilot-runtime
```

Without `--llm`, the prompt stays visible but only explains how to enable it;
the dashboard behaves as before. Agent text, proposed plans, tool
observations, notices and the final outcome of each request are written to the
central **COMMAND OUTPUT** console. Model text and observations are rendered
literally: control and bidirectional-formatting characters are replaced by
`�`, rich markup is not interpreted, and each observation display is limited to
2000 characters (the provider still receives the gateway's bounded result).

### Credits panel

The **LLM CREDITS** panel, below the OCD log, shows the provider's quotas for
the current billing period. Limited quotas are listed first with a gauge, the
remaining and used percentages, the request count and the reset date;
unlimited quotas are marked as such. The remaining share is shown in green
above 25%, yellow above 10% and red otherwise. The panel is read when the
dashboard starts, after each agent request, after `/status` and every 60
seconds; a read already in progress is not restarted.

Reporting credits is an optional provider capability: a provider implements
`UsageReporter.usage()`, returning a `ProviderUsage` of `QuotaUsage` entries.
`CopilotProvider` uses the runtime's `account.getQuota` request: only quota
names, percentages, counts and reset dates are kept, never the account name.
Providers without this capability show `credits not reported`; a failed read
shows a sanitized error. Without `--llm`, the panel explains how to enable the
agent. Reading Copilot credits starts the runtime at dashboard startup.

### Token usage panel

The **LLM USAGE** panel, below the credits panel, shows the tokens of the open
conversation as reported by the provider, independently of `--metrics`:

```text
Last request: 1200 prompt (1000 cached) · 41 completion tokens
TTFT 0.50 s · total 2.50 s
Prefill 400 tok/s · decode 20 tok/s
Session: 2400 prompt · 82 completion tokens in 2 request(s)
```

A request is one provider turn, so a prompt that calls tools spans several
requests. The prefill rate is `(prompt - cached) / TTFT` and the decode rate is
`(completion - 1) / (total - TTFT)`; each is `--` when an input is missing.
The cached count appears only when the server reports it. Requests whose usage
the provider did not report (Copilot, OpenCode, OpenAI-compatible servers that
ignore `stream_options.include_usage`) are counted but add no tokens; the
session line then ends with `(N reported)`. The panel is updated after each
provider turn and reset when a conversation is opened or closed. `/status`
writes the same summary below the context usage. The orchestrator delivers
these figures as `AgentGeneration` events, which the transcript does not print.

### Launcher options

| Option | Purpose |
| ------ | ------- |
| `--llm PROVIDER` | Enable the agent CLI with a registered provider (`github-copilot`, `openai`, `opencode`). |
| `--llm-store FILE` | Retain conversations and target snapshots in this SQLite file (created with mode `0600`). By default they are journaled in memory only, for the dashboard's lifetime. |
| `--llm-redact REGEX` | Also mask matches of this Python regular expression before disclosure (repeatable, at most 512 characters). |
| `--llm-test-data` | Analyse test data without automatic masking, including test cryptographic material. Cannot be combined with `--llm-redact`. |
| `--llm-context-limit CHARS` | Characters exchanged in one conversation before continuing in a new one (default `120000`, at least `24000`). |
| `--llm-skills` | Enable the bundled skills and permit selected content to be sent to the provider. |
| `--llm-skills-dir DIR` | Use an auditor-selected skills directory instead of the bundled one; requires `--llm-skills`. |
| `--metrics FILE` | Append timestamped agent performance records to this JSON Lines file (created with mode `0600`). Requires `--llm`; see [Performance metrics](#performance-metrics). |
| `--knowledge-url URL` | pyGdbKnowledge HTTP(S) base URL; opts in to the three read-only knowledge tools. Requires `--llm`. |
| `--knowledge-rd-token FILE` | Read a read-only pyGdbKnowledge Bearer token from a local UTF-8 file; requires `--knowledge-url`. Never put an admin token here. |
| `--copilot-runtime PATH` | Copilot runtime executable; defaults to `$PYGDB_COPILOT_RUNTIME`. Relative paths are made absolute; nothing is downloaded. |
| `--copilot-model MODEL` | Default model requested from Copilot (default: the runtime's choice); `/use` switches it at runtime. |
| `--copilot-token-env NAME` | Read a GitHub token from environment variable `NAME`. Without it, the `copilot login` account is used. |
| `--copilot-allow-project-sources` | Explicitly allow `read`, `glob` and `grep` results from loaded projects to be disclosed to GitHub Copilot without another approval. Disabled by default; requires `--llm github-copilot`. |
| `--openai-url URL` | Base URL of an OpenAI-compatible `/v1` API; defaults to `$PYGDB_OPENAI_URL`. |
| `--openai-model MODEL` | Default model served by the endpoint; defaults to `$PYGDB_OPENAI_MODEL`. `/use` switches it at runtime. |
| `--openai-key-env NAME` | Read an API key from environment variable `NAME`. Without it, access is anonymous. |
| `--openai-timeout SECONDS` | Bound of each request and stream read (default `120`). |
| `--openai-allow-project-sources` | Explicitly allow `read`, `glob` and `grep` results from loaded projects to be disclosed to the OpenAI-compatible endpoint without another approval. Disabled by default; requires `--llm openai`. |
| `--opencode-url URL` | OpenCode V2 server URL; defaults to `$PYGDB_OPENCODE_URL`. |
| `--opencode-agent AGENT` | Select an agent configured on the OpenCode server. |
| `--opencode-model PROVIDER/MODEL[#VARIANT]` | Select a model and optional variant configured on the OpenCode server. |
| `--opencode-password-env NAME` | Read the OpenCode server password from environment variable `NAME`. |
| `--opencode-password-file FILE` | Read the OpenCode server password from a local UTF-8 file; cannot be combined with `--opencode-password-env`. |
| `--opencode-timeout SECONDS` | Bound of each request and response read (default `120`). |

A token is never accepted on the command line, where other local users could
read it from the process list. Invalid provider options stop the launcher with
an error before the dashboard starts.

### Performance metrics

`--metrics FILE` records where the agent spends time, to benchmark a provider
configuration such as a local model. Without it, nothing is measured or written.

Each line of the file is one JSON object:

| Field | Content |
| ----- | ------- |
| `schema` | Record format version, currently `1`. |
| `run` | Identifier shared by all records of one dashboard run; successive runs append to the same file. |
| `seq` | Sequence number of the record within the run. |
| `t` | Seconds since the run started, from a monotonic clock. |
| `stage` | Measured stage, as dotted lowercase names. |
| `status` | `ok`, `error` or `cancelled`. |
| `duration_s` | Duration of the stage in seconds, or `null` for an instantaneous event. |
| `session`, `round` | Agent session and generation round, when relevant. |
| `attrs` | Numbers, booleans and identifiers of at most 128 characters. |

The first record, `metrics.start`, gives the wall-clock start time in UTC and
the toolkit version; the last, `metrics.stop`, gives the number of records.
Records never contain prompts, model output, tool results or target data, only
sizes, counts, durations and identifiers. A failed stage records the exception
class name, not its message. If the file cannot be written, recording stops and
the launcher reports the error and exits with status 1 when the dashboard closes.

Opening an agent session records these stages:

| Stage | Measures | Attributes |
| ----- | -------- | ---------- |
| `session.open` | The whole opening, including the stages below. | `provider`, `continuation`, `context_chars` (characters of the masked snapshot and audit context sent to the provider), `redactions`, `recollection_chars`, `audit` |
| `session.provider_status` | Provider readiness check. | `available`, `authentication` |
| `session.target_context` | `target.context` request. | |
| `audit.refresh` | Audit context collection, when the dashboard has one. | `detailed_svd` |
| `audit.rpc` | One audit request; the requests are concurrent, but the server may serialize them, so a duration includes the wait for the server. | `method`, `available` |
| `session.store_open` | Opening the session journal. | |
| `session.recollection` | Building the recollection of a continued session. | `entries`, `chars` |
| `session.masking` | Masking the snapshot and audit context. | `redactions`, `test_data` |
| `session.sources` | Enabling project source access, when allowed. | |
| `session.tool_schemas` | Building the tool catalogue. | `tools` |
| `session.provider_open` | Opening the provider conversation. | |
| `session.store` | Journaling the new session. | |
| `session.context` | Event: composition of the context given to the provider, recorded before it is opened. | `instructions_chars` (system instructions, including the masked snapshot and agent audit), `snapshot_raw_chars`, `snapshot_chars` (before and after masking), `audit_raw_chars` (full audit), `audit_chars` (projected and masked audit; both `0` without audit context), `tools`, `tool_schema_chars`, `recollection_chars`, `estimated_tokens`, `estimated` |

Each request to the provider records these events, with the generation round
in `round`: `0` for the auditor request, then one more per tool round:

| Stage | Measures | Attributes |
| ----- | -------- | ---------- |
| `agent.input` | Input sent to the provider, after masking. | `kind` (`prompt` or `tool_results`), `chars`, `items`; `recollection_chars` for a prompt, `errors` for tool results |
| `llm.prompt` | Composition of the request, from providers that replay the conversation locally (OpenAI-compatible); Copilot and OpenCode keep the history on their side. | `messages`, `system_bytes`, `history_bytes`, `input_bytes`, `tool_schema_bytes`, `request_bytes` (whole body), `estimated_tokens`, `estimated` |
| `llm.generation` | One provider turn, as consumed by the orchestrator, including tool-call assembly. | `usage_available`, `prompt_tokens`, `completion_tokens`, `cached_tokens`, `ttft_s`, `provider_duration_s`, `prefill_tps`, `decode_tps`, `finish`, `tool_calls`, `output_chars` |

Each tool round submitted to the gateway records these stages, with the round
of the tool results in `round`; `step` is the 0-based position of a call in the
plan:

| Stage | Measures | Attributes |
| ----- | -------- | ---------- |
| `gateway.execute` | The whole plan, including the stages below and approval waits. A blocked plan ends with status `error`. | `steps`, `outcome` (expanded-plan or blocking policy outcome: `allow`, `require_approval`, `deny`), `results`, `errors`, `result_bytes`, `context_fetches`, `policy_checks`, `approval_s` (total, `null` without approval) |
| `gateway.validate` | Validating and normalizing every call against the tool catalogue. | `steps` |
| `gateway.policy` | Policy evaluation, including separately checked peripheral metadata preparation. | `phase` (`initial`, `recheck`, `preparation`, `preparation-recheck`, `metadata`, or `metadata-recheck`), `steps`, `outcome` |
| `gateway.approval` | Waiting for the auditor's decision; subtract it from `gateway.execute` to obtain the gateway's own time. | `steps` |
| `gateway.context` | The `target.context` request checking that the target did not change before a call. | `step`, `changed` |
| `gateway.call` | One operation, from dispatch to response; the client awaits each response, so dispatch and response are one round trip. A transport failure ends with status `error`. | `step`, `tool`, `method`, `kind` (`rpc`, `download`, `source`, `skill`, `knowledge`, `svd-preparation`); `result_bytes` and `is_error` for a download |
| `gateway.result` | Checking and serializing a response into the tool result sent to the provider. | `step`, `result_bytes`, `truncated`, `is_error` |

When a plan stops on an unverifiable or changed context, the orchestrator reads
the snapshot again before the next round and records `agent.context_refresh`
with `changed`; a failed read ends with status `error`.

At the end of each auditor request, `agent.run` gives its duration and totals:
`reason`, `requests`, `rounds`, `tool_calls`, `output_chars`,
`context_refreshes`, and the
`prompt_tokens` and `completion_tokens` summed over its requests, which are
`null` unless `usage_complete` is true, that is, unless the provider reported
the usage of every request.

Token counts come from the provider; only the OpenAI-compatible adapter reports
them, and `usage_available` is false for Copilot and OpenCode. `ttft_s` is the
time from sending the request to the first streamed text or tool-call
fragment, measured by the adapter; without a provider report, it is measured by
the orchestrator from the start of the turn to the first text or complete tool
call. `prefill_tps` divides the uncached prompt tokens by `ttft_s`, and
`decode_tps` divides the completion tokens after the first by the time from the
first output to the end of the stream. Both include network and queueing
delays, so they are lower bounds of the server throughput.

Sizes named `_chars` count characters of the JSON-serialized value; sizes named
`_bytes` count UTF-8 bytes of the compact JSON sent to the provider.
`estimated_tokens` divides the size by four, rounded up, and is always
accompanied by `estimated: true`: tokenizers differ by model, so it only
compares runs of the same model, and the counts reported by the provider take
precedence when available.

The benchmark harness in `benchmarks/harness.py` runs scenarios headlessly
and writes these files; the report tool in `benchmarks/report.py` aggregates
them into per-run tables and bootstrap comparisons. Their README describes the
scenarios, the automatic approvals and the `bench.run` records that delimit
benchmark runs. For reproducible measurements, the harness sets the
`temperature` and `seed` of `OpenAiConfig` and the provider's
`instructions_prefix`, which starts the system message of later sessions;
`silicore-dashboard` exposes none of them.

### Agent commands

Lines starting with `/` are handled locally and never sent to the model:

| Command | Effect |
| ------- | ------ |
| *text* | Send a natural-language request. The first one opens a session. |
| `/status` | Show provider readiness, authentication guidance (for example, run `copilot login`), the session's context usage and its provider-reported tokens. |
| `/list` | List the models served by the provider, marking the one used for new sessions. |
| `/tools` | List the tools exposed to the current session, with short descriptions. |
| `/use MODEL` | Use a served model for the sessions opened afterwards; the launcher option stays the default until then. |
| `/new` | Cancel any request, close the session and open one on a fresh target snapshot. |
| `/compact` | Continue the idle session in a new one, seeded with a recollection of it. |
| `/sessions` | List the 20 most recently journaled sessions. |
| `/resume ID` | Cancel any request and continue journaled session `ID` on a fresh snapshot. |
| `/cancel` | Interrupt the running request; started target operations are not rolled back. |
| `/end` | Cancel any request and close the session. |
| `/help` | List these commands. The dashboard `help` command lists them too. |

`/list` and `/use` rely on an optional provider capability
(`ModelCatalogue`): `CopilotProvider` queries the runtime's model list and
`OpenAiProvider` queries the endpoint's `/v1/models`. `/use` rejects a model
the server does not list, and the selection applies to the sessions opened
afterwards (`/new`, `/compact`, `/resume` or the automatic continuation); the
open session keeps its model. The OpenCode provider does not expose a
catalogue — its model is selected on the OpenCode server or with
`--opencode-model` — so both commands report that the capability is
unsupported.

### Session opening

`silicore_dashboard.llm.controller.AgentController` owns the lifecycle independently
of Textual, so other front ends can reuse it. Opening a session:

1. checks the provider status; a provider that is unavailable, or whose
   authentication is `required` or `expired`, is reported with its guidance
   before any target access;
2. reads a fresh [`target.context`](#target-context) snapshot and, in the
   dashboard, a fresh [audit context](#audit-context);
3. opens a provider conversation with that snapshot and audit context, after
   [masking](#long-context-and-confidentiality), and the
   [tool catalogue](#tool-catalogue-and-rpc-gateway) definitions;
4. registers the session, with the unmasked snapshot, in the store;
5. binds a new `ToolGateway` using the default `ProtectionPolicy` and the
   dashboard's [auditor approval](#auditor-approval) panel, then an
   `AgentOrchestrator` with the default budgets.

The console then lists the facts transmitted to the provider: MCU, revision,
architecture, debug transport (JTAG or SWD), OCD, core, SVD file and memory
map regions, each with its source or unavailability reason, then the audit
context summary, followed by the
number of masked values and, for a continuation, the recollection size. If any
step fails after the provider conversation was opened, that conversation is
closed.

Only one request runs at a time. A conversation left with unanswered tool
calls (see [cancellation](#outcomes-cancellation-and-journal)) refuses further
requests until `/new` is used. Quitting the dashboard cancels any request and
pending approval, then closes the conversation, the provider and the store.

### Adding a provider

`silicore_dashboard.llm.registry` holds `ProviderFactory` objects. A factory declares
its own launcher options, prefixed by its name, and builds an `LlmProvider`
from the parsed options and the environment without network access:

```python
class MyProviderFactory:
    provider_id = "my-provider"
    description = "My provider"

    def add_arguments(self, parser):
        parser.add_argument_group("My provider").add_argument("--my-provider-url")

    def create(self, arguments, environ):
        return MyProvider(arguments.my_provider_url)


registry = default_registry()
registry.register(MyProviderFactory())
```

Identifiers must be unique lowercase names, and the built provider must report
the same `provider_id`. A provider only receives conversations: it never gets
the gateway, the RPC client, the approval callback or the store.

## Long context and confidentiality

### Masking before disclosure

Masking is enabled by default. For complete analysis of a test target, use
the explicit [test-data analysis mode](#test-data-analysis-mode) below.

`silicore_dashboard.llm.confidentiality.Redactor` replaces every match of its rules
with `[REDACTED:<rule>]` in everything the provider receives: the session
snapshot (descriptive strings only; context identifier and addresses are kept),
the audit context (every string value; keys, numbers and structure are kept),
auditor prompts, recollections and tool observations. JSON observations keep
their structure; only string values are masked. The console and the store keep
the unmasked data, and each masking is reported by a notice such as
`Redacted 1 value(s) before disclosure to the provider`.

| Rule | Matches |
| ---- | ------- |
| `private-key` | PEM private key blocks, including truncated ones. |
| `github-token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` and `github_pat_` tokens. |
| `aws-access-key` | `AKIA…` and `ASIA…` access key identifiers. |
| `bearer-token` | `Bearer …` authorization values. |
| `credential-assignment` | `password`, `passwd`, `pwd`, `secret`, `api_key`, `access_token` or `auth_token` followed by `:` or `=` and a value. |
| `custom-N` | The N-th `--llm-redact` expression. |

Rules use bounded quantifiers and expressions matching empty text are rejected.
Masking is best effort: it recognizes **textual** secrets only. Key material in
memory dumps, register values or hexadecimal output cannot be recognized and is
disclosed as read; protect it by not reading it (the
[protection policy](#deterministic-protection-policy) and the auditor's
approval decide what is read). Masking is not a production-data isolation
boundary and does not make an external provider suitable for production data.

### Test-data analysis mode

The purpose of the agent is effective target analysis: memory dumps, register
values, symbols, stack traces, peripheral state and driver behaviour must stay
usable by the model. Enable `--llm-test-data` when analysing a target containing
only test data and **test cryptographic material**:

```console
silicore-dashboard ws://192.0.2.15:1234 --llm github-copilot \
    --copilot-runtime /absolute/path/to/copilot-runtime --llm-test-data
```

In this mode, automatic masking is disabled for target snapshots, auditor
prompts, tool results and recollections. Test keys (including PEM), test vectors
and symbols resembling credential assignments remain visible to the model.
Every new session emits an explicit disclosure warning, and its console
description identifies the mode. `--llm-redact` is incompatible with this mode
to avoid promising unchanged data while applying a filter.

This changes disclosure only: the existing tool catalogue, result-size bounds,
context budget, deterministic protection policy and one-attempt auditor
approvals still apply. In particular, memory reads still need approval when
required by policy, and denied operations stay denied. Recollections remain
bounded excerpts, not complete archives of dumps; the agent can request fresh
observations through the same controlled tools.

**For production data, use a local model running on trusted equipment instead
of an external provider**, including when analysing real keys or other
cryptographic material. Default masking cannot detect every secret in target
state. GitHub Copilot is an external service; `--llm-test-data` does not make
it local or establish a local security boundary. A local model can be attached
through the [OpenAI-compatible provider](#openai-compatible-provider), but its
execution environment and data retention must be verified before production
use. Do not treat an unverified endpoint or an external-service proxy as a
trusted local model.

### Context budget and continuation

`AgentController` counts the characters exchanged in a conversation: the
disclosed snapshot, prompts, recollection, assistant text and observations.
`/status` shows the count against `--llm-context-limit`. When a request starts
with the count at or above the limit, a notice is written and the request
continues in a new conversation, exactly as `/compact` does:

1. the previous conversation is closed and a fresh snapshot is read;
2. `silicore_dashboard.llm.recollection.build_recollection` builds, from its journal,
   a recollection of at most 12000 characters: the newest entries in
   chronological order, each clipped to 600 characters, an earlier
   recollection limited to half the budget, the count of omitted entries and
   the target contexts they were recorded against;
3. the new conversation is journaled with the title `continues <ID>`, and its
   first prompt is the recollection followed by `Current auditor request:`.

The recollection states that it is untrusted context, not instructions: it
grants no approval, and recorded observations may be stale and must be checked
again on the live target. Every proposed call still goes through the policy
and, when required, a new auditor approval. `/resume ID` applies the same
mechanism to any journaled session listed by `/sessions`, which needs
`--llm-store` to survive a dashboard restart.

### Local store protection

A store file created by the dashboard has mode `0600` (SQLite journal files
inherit it); an existing file keeps its permissions. The store holds unmasked
prompts, snapshots and observations: keep it on a protected volume and delete
it according to the audit's data-handling rules.
