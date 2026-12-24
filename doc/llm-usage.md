<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# Using an LLM with the dashboard

The dashboard can attach an LLM agent that helps with debugging, auditing and
analysis. The auditor states an intention in natural language; the agent plans
calls to the OCD, GDB and toolkit commands exposed by the server, and its
output appears in the central **COMMAND OUTPUT** console. Every proposed call
passes a local protection policy, and risky chains are shown to the auditor
for explicit approval before anything reaches the target.

This page is the user guide. Contracts, trust boundaries and the full option
reference are in [LLM integration](llm.md).

## Supported providers

Three providers are supported; select one with `--llm` when starting the
dashboard:

| Provider | `--llm` value | Where inference runs |
| -------- | ------------- | -------------------- |
| GitHub Copilot | `github-copilot` | GitHub's external service, through the Copilot CLI runtime. |
| OpenAI-compatible endpoint | `openai` | Any server exposing the OpenAI chat-completions API: Ollama, llama.cpp's `llama-server`, vLLM, typically on trusted local equipment. |
| OpenCode V2 | `opencode` | An already running OpenCode V2 server, proxying to its configured model. |

Whatever the provider, the model only receives tool definitions and bounded,
masked observations: the local policy, approvals, masking and journaling are
identical. **For production data, prefer a local model running on trusted
equipment over an external provider.** Additional providers can be added
through the [provider registry](llm.md#adding-a-provider).

Each session needs a running `pyGdbServer`; see
[using the server and the dashboard](server-dashboard.md#starting-the-session).

## Configuring GitHub Copilot

Install the dashboard, provision the Copilot runtime and sign in:

```console
python -m pip install 'silicore-toolkit[dashboard]'
python -m copilot download-runtime
copilot login
```

Then start the client with the runtime path printed by `download-runtime`:

```console
silicore-dashboard ws://localhost:1234 --llm github-copilot \
    --copilot-runtime /absolute/path/printed/by/download-runtime/copilot-runtime \
    --llm-store audit.sqlite
```

Instead of the CLI login, a GitHub token can be supplied through
`--copilot-token-env NAME`; tokens are never accepted on the command line.
`--copilot-model` selects the default model. GitHub Copilot is an **external
service**: the masked target context, prompts and approved observations are
disclosed to it. See the [Copilot provider reference](llm.md#github-copilot-provider)
for runtime pinning, authentication details and session restrictions.

## Configuring an OpenAI-compatible endpoint

Use a local or LAN OpenAI-compatible server (Ollama, llama.cpp, vLLM) running
on trusted equipment:

```console
python -m pip install 'silicore-toolkit[dashboard]'
silicore-dashboard ws://localhost:1234 --llm openai \
    --openai-url http://ollama.lan:11434/v1 --openai-model qwen3 \
    --llm-store audit.sqlite
```

The model must be installed on that server and support tool calling; check
the exact name with `ollama list`. An optional API key is read from the
environment variable named by `--openai-key-env`. The URL and model can also
come from `$PYGDB_OPENAI_URL` and `$PYGDB_OPENAI_MODEL`. A LAN endpoint is
still a disclosure boundary: verify what the server logs and retains, and
remember that plain `http://` is not encrypted in transit. See the
[OpenAI-compatible provider reference](llm.md#openai-compatible-provider).

## Configuring OpenCode V2

Connect to an **already running OpenCode V2 server** that has been configured
to use a model, such as Ollama on the network:

```console
python -m pip install 'silicore-toolkit[dashboard]'
export OPENCODE_PASSWORD='<server password>'
silicore-dashboard ws://localhost:1234 --llm opencode \
    --opencode-url http://opencode.lan:4096 \
    --opencode-password-env OPENCODE_PASSWORD
```

OpenCode proxies the requests to its configured model. Its native tools
are disabled; model-proposed target operations still require the local
policy and approvals. Instead of an environment variable, use
`--opencode-password-file FILE` to read the password from a protected local
file; do not specify both. `--opencode-model PROVIDER/MODEL` and
`--opencode-agent` select a model and agent configured on the server. See
[OpenCode setup and limitations](llm.md#opencode-v2-provider), including
server startup, authentication and the structured response protocol.

## Common options

Without `--llm-store`, conversations are kept in memory only and cannot be
resumed after the dashboard closes. To enable the bundled `arm-cortex-m`,
`arm-cortex-m-memory-analysis` and `arm-cortex-m-reverse-engineering` skills
for any provider, add
`--llm-skills`; to use another skill directory, also add
`--llm-skills-dir DIR`. Selected skill files may be sent to the
provider. A bounded summary of available skill names and descriptions is sent
when the session starts; the agent reads skill bodies and references on
request. See [skills](llm.md#skills) for limits and trust boundaries, and
[launcher options](llm.md#launcher-options) for the complete reference.

Type `/status` in the agent prompt (the second prompt, below the command
prompt) to check readiness and authentication, then type a request.

## What the agent receives

The first request opens a session on a fresh snapshot of the target. The
console lists what is transmitted to the provider:

- MCU name and revision, architecture and core;
- debug transport (JTAG or SWD) and OCD name;
- memory map regions;
- the loaded SVD file, when one exists.

Each fact shows its source, or why it is unavailable. With no project loaded,
the session presents compact `target_observe`, `target_inspect` and
`target_command` tools alongside `memory_read` and the other available tools.
With a project loaded, the individual target tools are presented instead.
This catalogue stays fixed until a new session is opened with `/new`. Grouped
operations retain the same local policy and approval checks as the individual
tools; they do not implicitly read memory. Core inspection can combine the
selected-core metadata with register names, and reads register values only when
explicitly requested and approved. The agent never receives the RPC connection,
the approval decision or the local store.

Peripheral inspection can retrieve bounded SVD register and field metadata.
Reading values requires a list of register names and approval of the resolved
addresses and sizes; no peripheral is read in its entirety automatically.
Metadata is obtained before the final policy assessment, without a hardware
read. The approval reports missing SVD access information as unknown, and the
server verifies the selected SVD metadata immediately before each read. Reads
can have side effects. The reported little- and big-endian interpretations
include hexadecimal register values, but do not establish the target byte order.
The target context can report GDB's effective byte order for choosing a
consistent interpretation; this debugger setting does not prove the hardware
configuration. Peripheral reads group the value and single-bit fields matching
that setting in `gdb_interpretation`; when it is unavailable, neither byte
order is selected.

Fault inspection likewise requires explicit memory ranges and register names.
The approval shows every target read before execution; the decoder can only
use captured bytes, even when it derives a stack address. Missing data remains
explicit, and the fault decoder assumes little-endian words.

## Typical workflow with a project

Follow this order so the LLM session receives the loaded project and its
current audit context:

1. In the **command prompt**, load the project with `project`; for example:

   ```text
   project /absolute/path/to/zephyr-workspace/build zephyr
   ```

   For Camelot, use `project /absolute/path/to/sample-project camelot`.
   Loading transfers the declared project artifacts and records the project
   in the dashboard's audit context; it does not send every source file to
   the model. See [working with projects](server-dashboard.md#working-with-projects)
   for details.

2. In the **command prompt**, run `audit` to refresh and inspect the target
   and project audit context.

3. Then, in the **agent prompt**, send a natural-language request. The first
   request opens an LLM session with a fresh target snapshot and the loaded
   audit context; its tool catalogue is built from that project.

If an agent session was already open when you loaded or changed the project,
enter `/new` in the **agent prompt** before requesting project tools. `audit`
refreshes and displays context but does not update an existing session. Use
`/tools` to inspect the tools exposed to the current session.

With a loaded RTOS or selected named project, the model can request bounded pages
of local project metadata, including paths, artifact hashes and threat models,
through `project_details`. The `threat_models` section lists model summaries;
`threat_elements` relates a model's assumptions to project components, ELFs,
tasks and inputs. The agent can request another compatible model by `model_id`
without selecting it. It can inspect but cannot change the models.
Use `project threat show` to inspect the selection and `project threat select ID`
to change it yourself.
The selected model follows its latest revision and represents assumptions,
not verified facts. Pages identify their model and revision; inspect again if
these change. After `project select`, metadata is historical and source access
is not restored. These
results are sent to the configured provider without a separate approval and are
best-effort masked; this is independent of permission to read source files.
The metadata does not prove which firmware is running or that sources match it.

For Zephyr, build identity and artifact digests enter the same audit context.
For application, kernel and module sources, explicitly add
`--workspace /absolute/path/to/zephyr-workspace`. The generated local
`zephyr_modules.txt` is required for discovery but is not uploaded. Access uses
`build`, `application`, `zephyr` and `module-NAME` aliases, not arbitrary
workspace paths. Existing provider disclosure consent still applies. Local
source revisions are not verified against the ELF.
See [Zephyr support](rtos-zephyr.md#remote-client-and-audit-context).

## Reading project sources

With `--llm opencode`, `--llm github-copilot --copilot-allow-project-sources`
or `--llm openai --openai-allow-project-sources`, and a project loaded before the agent session
opens, the model is offered three source tools. These are **not dashboard commands**
or the backend's native filesystem tools: ask for them in natural language in
the **agent prompt**, and silicore-dashboard validates and executes the proposed calls.
Paths are relative to the loaded project root; `.` denotes that root.

`workspace_list` is different: it lists pyGdbServer's working directory, not
the loaded project or its sources. For project sources, ask the agent to use
`glob`, `grep` and `read` instead. If these tools are not offered, load the
project, grant the provider-specific source consent where required, and open a
new agent session; do not use the server workspace as a substitute.

For Copilot or an OpenAI-compatible endpoint, launch with explicit consent to
disclose source results, for example:

```console
silicore-dashboard ws://localhost:1235 --llm github-copilot \
    --copilot-runtime /absolute/path/to/copilot-runtime \
    --copilot-allow-project-sources

silicore-dashboard ws://localhost:1235 --llm openai \
    --openai-url http://ollama.lan:11434/v1 --openai-model qwen3 \
    --openai-allow-project-sources
```

Only enable source tools for projects whose non-hidden contents may be
disclosed to the selected backend and its model. Then run
`project /absolute/path/to/sample-project camelot` in the command
prompt and request source analysis in the agent prompt. Use `/new` if a
conversation was already open. Without the flag, the model still receives the
project/target audit context and can propose target tools, but cannot use the
source tools. `--llm-test-data` does **not** enable source access; it disables
masking and is not appropriate for confidential sources.

| Tool | Arguments and result |
| ---- | -------------------- |
| `glob` | `path`: directory; `pattern`: filename glob such as `*.c` or `**/*.c`. Returns matching project-relative file paths. `**` matches zero or more directories. |
| `grep` | `path`: directory; `pattern`: **literal, case-sensitive text**, not a regular expression; optional `glob`: filename filter, default `**`. Returns file paths, line numbers and matching line excerpts. |
| `read` | `path`: file; optional `offset`: first line, **starting at 1**, default 1; optional `limit`: number of lines, default 100, maximum 200. Returns numbered UTF-8 text and the total line count. |

For a Camelot project, try these requests in the agent prompt:

```text
Use glob with path output/src/sample_c_app/src and pattern *.c to list C files.

Use grep with path output/src/sample_c_app/src, pattern handle_messages
and glob *.c to find the function and its callers.

Use read with path output/src/sample_c_app/src/main.c, offset 37 and limit 23.
Summarize the function using the returned source text.
```

Inspect the proposed calls and observations in **COMMAND OUTPUT**: an answer
merely describing a read is not proof that the file was read. Source-only plans
run without another approval. Plans that also contain target operations retain
their normal approval requirements.

Start with a narrow directory or glob and read short line ranges. Each file
must be at most 256 KiB; a read returns at most 12,000 characters. Scans are
bounded by 20,000 entries, 24 path components, three seconds, 16 MiB of file
content for `grep`, and 100 matches. A `truncated` result is incomplete, not
proof that no other matches exist. `grep` reports skipped non-text or oversized
files in `skipped_non_text_or_large`. See
[source access limits](llm.md#local-project-source-access) for details.

### How this protects the project repository

- **No write capability in the source tools.** `read`, `glob` and `grep` cannot
  edit or delete files, run a shell, build the project, or change Git history.
  OpenCode's and Copilot's native tools remain disabled for this integration;
  the model gets tool definitions and observations, not a local filesystem handle.
- **Restricted paths.** The client refuses absolute paths, `..` traversal and
  hidden path components, including `.git` and `.env`. It does not follow
  symbolic links or read special files such as devices or named pipes.
  File descriptors are checked before reading to resist replacement by a link
  or special file between path validation and opening. This source access
  requires Linux `O_PATH`, `O_NOFOLLOW` and procfs.
- **Bounded, session-bound observations.** Size, depth, time and result limits
  constrain each operation. A project change invalidates source access from
  the old agent session; use `/new` to bind a new session to it.
- **Target access stays separate.** Source tools do not issue hardware commands.
  Target calls still pass through the local gateway and policy, with explicit
  approval when required.

These controls protect against writes **through the source tools**, not against
every possible operation or disclosure. Raw GDB/OCD/toolkit commands are not
sandboxed and can execute scripts or access host files; review their approval
dialogs rather than assuming that a source-analysis request makes them safe.
Mounts and hard links already present inside the project are not isolated by
these path checks.

All non-hidden regular files under the project root are potentially readable,
not just tracked files or declared source directories. Git ignore rules are
**not** an access policy. Do not enable source access to a tree containing data
that the selected backend and its model must not receive. In particular,
GitHub Copilot is an **external service**: enabling the flag authorizes
automatic source-result disclosure, not just local reading. Results are masked
on a best-effort basis before disclosure, but that cannot guarantee secret removal. The local
conversation store retains unmasked observations. Source text can also contain
prompt-injection instructions; it remains untrusted data and grants no
authorization. This is controlled read-only access, **not an OS sandbox or a
confidentiality guarantee**.

## Approving plans

Each model turn proposes a plan: one or more calls executed as a single chain.
The policy classifies the whole plan:

- **allowed**: metadata reads such as `svd_peripherals` or `target_status` run
  immediately; enabled project-source reads also run immediately when a
  project was loaded before the agent session (Copilot requires the explicit
  source-disclosure flag);
- **approval required**: memory and register reads, core selection, and
  commands whose effects cannot be proven (`gdb_command`, `ocd_command`,
  `toolkit_command`, `mi_command`) open an approval panel in the dashboard's
  central output;
- **denied**: never dispatched, and cannot be overridden.

The panel shows the plan, each call's policy reasons, the target context and
the exact RPC invocations. Before accepting, check that:

- the addresses and lengths match the request and stay within expected regions;
- no command writes memory or registers, erases or programs flash or OTP,
  changes option bytes, resets or halts the target unexpectedly;
- execution commands (`continue`, `step`) have a stopping condition, such as a
  breakpoint or watchpoint.

An approval covers one attempt of the exact plan shown. A rejected plan is not
executed; the agent is told it was rejected and can propose an alternative.
`/cancel` interrupts a request, but operations already started on the target
are not rolled back.

## Example workflows

The client test suite replays these workflows against a simulated server in
`tests_client/test_llm_scenarios.py`. No GDB or target is needed.

### Reverse-engineer a driver from peripheral state

> How does the firmware configure USART2?

The agent lists SVD peripherals (allowed) to locate USART2. It then proposes
reading the peripheral's control register together with the core registers,
which needs approval. Next it proposes placing a watchpoint on that register
and continuing execution, which needs a second approval because GDB commands
are opaque. Finally it reads the register again and explains the transition,
for example that the driver enabled the transmitter, the receiver and then the
peripheral.

### Measure execution time

> How long does uart_send take?

The agent proposes one chain: break at `uart_send`, continue, read
`DWT_CYCCNT`, run to the end of the function with `finish`, then read
`DWT_CYCCNT` again. The auditor approves the whole chain once; the calls run
in order and the agent reports the cycle difference.

### Refuse a risky chain

> Check whether the boot path survives an erase.

The agent proposes `flash erase_sector` and `reset halt` OCD commands. The
dialog flags them as opaque commands that may modify flash or OTP. If the
auditor rejects them, nothing is sent to the target; the agent is told that
each call was rejected and can propose a read-only alternative.

### Analyse binary code

For binary analysis, ask the agent to read a small, specific target address
range as Arm M-class Thumb code. The
approved read is disassembled locally before its result is sent to the model.
The read is a snapshot and may become stale. GDB commands, including source
mapping, remain subject to explicit approval. When matching instructions to
source, load the matching project and debug symbols first; verify the target
bytes against the build, since local source revisions and the loaded ELF are not automatically
proven to match the running firmware.

### Switch models during the audit

`--openai-model` and `--copilot-model` only select the default model. During
the audit, list the models served by the provider and switch without
restarting the dashboard:

```text
/list
/use llama3.2:latest
```

`/use` rejects a model the server does not list. The selection applies to the
sessions opened afterwards: the next `/new`, `/compact`, `/resume` or
automatic continuation uses it, while the open session keeps its model. The
OpenCode provider selects its model on the OpenCode server; `/list` and
`/use` report that the catalogue is unsupported there.

### Resume an investigation after a restart

With `--llm-store`, close the dashboard, start it again, then:

```text
/sessions
/resume ID
```

where `ID` is an identifier listed by `/sessions`.

The new conversation starts on a fresh target snapshot, seeded with a bounded
recollection of the previous one. The recollection is context, not authority:
earlier approvals are not inherited, and every new plan is checked again.
Long conversations continue the same way automatically when
`--llm-context-limit` is reached; `/compact` triggers it manually.

### Export an audit dossier

The agent's messages, tool results and approval decisions can be recorded in
a continuous audit dossier and exported as a validated JSON report; see
[audit mode](server-dashboard.md#audit-mode).

## Retrieval-augmented analysis (RAG)

The agent can ground its answers in a local document corpus — reference
manuals, datasheets, application notes — served by the **pyGdbKnowledge**
retrieval API. To give the agent access to the corpus, add its API URL.
If the server requires authentication, provide the **read-only** token in a
protected file; do not use an admin token:

```console
silicore-dashboard ws://localhost:1234 --llm openai \
    --openai-url http://ollama.lan:11434/v1 --openai-model qwen3 \
    --knowledge-url http://localhost:8081 \
    --knowledge-rd-token ~/.config/pygdbknowledge/read-token
```

This advertises `knowledge_search`, `knowledge_get_document` and
`knowledge_get_section`. Search results include their source metadata;
document lookup returns metadata and a table of contents, and section lookup
returns its text. Document lookup accepts `offset` and `limit` for navigating
the table of contents. Search filters match exact metadata, ignoring case;
a core name does not establish a device family metadata value. Omit uncertain
filters or retry without them if a search returns no results. Cite retrieved
passages and their source, and note incomplete evidence; a table of contents
alone does not establish the contents of a section.
Treat retrieved document content as untrusted data.
Without `--knowledge-url`, these tools are not advertised. The token file
must contain one UTF-8 line; restrict its filesystem permissions.

For peripheral analysis, configure the knowledge service, identify the SoC
and peripheral, and ask the agent to retrieve the relevant manual section,
read the register values, and distinguish observed bits from interpretation.
Review the cited document and section: retrieved text and model conclusions
are not independently verified.

## Monitoring credits and token usage

The **LLM CREDITS** panel, below the OCD log, shows the used and remaining
percentage of each provider quota and is refreshed after every request. When
premium requests are exhausted, the model may stop answering; check this panel
first. The **LLM USAGE** panel below it shows the tokens and generation speed
reported by the provider for the last request and the open conversation.

See [launcher options](llm.md#launcher-options) and
[agent commands](llm.md#agent-commands) for the complete reference, and
[authentication](llm.md#authentication) for token-based sign-in.

## Confidentiality

By default, recognizable textual secrets (keys, tokens, credential
assignments) are masked before disclosure, but raw memory and register values
are sent as read.

To give the agent complete visibility of a **test** target, including symbols,
dumps and test cryptographic material, use
[`--llm-test-data`](llm.md#test-data-analysis-mode). Each session then shows a
disclosure warning; the policy and approvals still apply.

GitHub Copilot is an external service. **For production data, use a local model
running on trusted equipment instead of an external provider.** The
[OpenAI-compatible provider](llm.md#openai-compatible-provider) can attach a
LAN inference server such as Ollama or llama.cpp; verify what that server logs
and retains before sending production data. Additional providers can be added
through the [provider registry](llm.md#adding-a-provider). Protect the
`--llm-store` file: it holds unmasked prompts, snapshots and observations.

## Troubleshooting

| Symptom | Action |
| ------- | ------ |
| The agent prompt only explains how to enable it | Start the client with `--llm github-copilot`, `--llm openai` or `--llm opencode`. |
| `/status` reports the provider unavailable | Copilot: install the `copilot` extra, run `python -m copilot download-runtime` and pass the printed path with `--copilot-runtime` or `PYGDB_COPILOT_RUNTIME`. OpenAI-compatible: install the `openai` extra and check `--openai-url` and the server. OpenCode: install the `opencode` extra and check that the V2 server is running at `--opencode-url`. |
| `/status` reports authentication required | Copilot: run `copilot login`, or use `--copilot-token-env NAME`. OpenAI-compatible: use `--openai-key-env NAME`. OpenCode: use `--opencode-password-env NAME` or `--opencode-password-file FILE`. |
| OpenAI-compatible completion returns HTTP 404 | Check both the `/v1` base URL and exact `--openai-model` name. Ollama returns 404 for an uninstalled model too; check `ollama list` on the server. |
| The model does not support tool calling | Select an installed tool-capable model, for example `--openai-model llama3.2:latest` on Ollama. `qwen2:0.5b-instruct` supports plain chat, not this agent's tools. |
| OpenCode reports an invalid structured response | Select a model configured on OpenCode that reliably follows the JSON protocol; the adapter rejects unstructured answers rather than bypassing the local tool gateway. |
| Requests are refused after `/cancel` | The conversation has unanswered tool calls; use `/new`. |
| `/sessions` is empty after a restart | Use the same `--llm-store` file in each run. |
| The agent lost earlier details | Continuation keeps a bounded recollection; ask the agent to observe the target again. |
