<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# Using the server and the dashboard

This chapter covers client-server sessions: running toolkit commands through
`pyGdbServer` and the `silicore-dashboard` terminal client, transferring
files, loading a project from the client workstation, and recording an audit.
Server configuration is covered in the [server reference](pygdbserver.md),
and the underlying JSON-RPC methods in the [server JSON API](server-api.md).

## Starting the session

Choose an [example configuration](configuration-examples.md), save it as
`servercfg.json`, and adapt the probe, target and executable paths. Run:

```console
pyGdbServer servercfg.json
```

In another terminal, activate the installed environment and connect the
dashboard to the WebSocket address selected in the configuration:

```console
silicore-dashboard ws://localhost:1234
```

Use the configured port: the OpenOCD example uses `1235`, whereas the pyOCD
example uses `1234`. The server starts the OCD, connects GDB, imports the toolkit
and runs the configured initialization commands before accepting clients.

![Terminal dashboard](silicore-dashboard.png)

Keep the API on loopback for local sessions. Remote access requires a trusted
network and appropriate TLS/authentication protection; the server configuration
alone does not provide those protections.

## Running commands through the dashboard

The screen shows live OCD/GDB logs, command output, target execution state and
an expandable SVD peripheral/register tree. Enter toolkit or GDB commands
directly; use `gdb <command>` for explicit GDB commands and `monitor <command>`
for OCD commands. Opening a peripheral node runs `svd show <peripheral>`;
selecting a register runs `svd show <peripheral> <register>`. The client loads
the target-matched SVD at connect time and also supports explicit `svd read`
commands. Enter `quit` or press `Ctrl+Q` to exit only the dashboard. Enter
`quit --all` to request orderly shutdown of the server, GDB, and OCD before
the client exits.

A second prompt, below the command prompt, sends natural-language requests to
an optional LLM agent. Start the client with `--llm <provider>` to enable it;
see [using an LLM with the dashboard](llm-usage.md).

Memory inspection uses the same command prompt and output panel as other
toolkit commands, with no separate command parser or automatic memory scan:

```text
memmap discover --verify
memmap show
memmap bases st
memmap probe --known --max-reads 16
memmap report "reports/mapping.json"
```

SVD loading is not required. `help` includes the registered `memmap` reference.
Report files are written by GDB on the server, and the destination directory
must already exist. Explicit-range sampling requires the same consent flags
as direct GDB; neither the client nor the server relaxes these rules.

The right target-information panel shows the active physical CPU core and its
TCP endpoint. Its core selector lists the discovered CPUs and selects through
`target.select_core`; it is disabled when inventory is unavailable. The display
refreshes periodically and after a `dap core` command. A failed selection
restores the confirmed active core and reports the error in the command-output
panel. `dap core list`, `dap core`, and `dap core <id>` are also accepted
directly at the command prompt for both pyOCD and OpenOCD.

The left panel contains the GDB and OCD logs, plus LLM credits and usage. Its
header arrow points left while open; click it to collapse the panel, when it
points right. Wide layouts leave a narrow arrow rail and give the central panel
more room while keeping the target panel fixed. Compact layouts reduce the logs
panel to a short row.

Enter `help` in the dashboard prompt for the client commands, the available
pyGdbToolkit commands, and links to the GDB and configured OCD manuals. Use
`help <COMMAND_NAME>` for command details. GDB CLI commands use `gdb <command>`; commands for the selected OCD use
`monitor <command>`.

After loading an RTOS project, `elf list` lists its transferred executables and
`elf select PROJECT_RELATIVE_ELF_PATH` selects one. Use `elf help` or `help elf`
for all arguments. For example:

```text
elf list
elf select output/build/camelot_private/hello.elf
elf inspect
elf sections --offset 0 --limit 20
elf symbols --table .symtab
elf symbol-lookup main
elf address-lookup 0x08000100
elf relocations
elf memory-map
elf function-disassemble main --max-bytes 128
elf investigate-function main
```

These are bounded, local analyses of the transferred build artifact; its digest
is rechecked and the result does not establish what is running on the target.
The function investigation includes available DWARF locations but not source
text or live target observations. When multiple ELFs are present, select one
first; a single executable is used automatically. ELF selections are reset
when the RTOS project changes.

The command prompt retains the last 40 submitted commands. Use `Up` and `Down`
to browse them; enter `history` to list the retained commands in the output
panel. This history is local to the client session.

## Firmware reverse engineering in the dashboard

Structured tool calls and results, firmware metadata, evidence and journal entries
are shown as indented keys and values. Long tool results remain bounded and
indicate when their display is truncated. Ordinary non-JSON output remains text.

The firmware workspace is local to the dashboard. Acquisition requires a
connected, stopped target, but importing an existing image, viewing saved
analysis and correlating it with a local SVD do not. Select the central
**Firmware** tab to open reverse review; activating it refreshes the image
list, even when the server is disconnected. The central panel retains the
**Output** tab alongside the reverse views; the target and log panels remain
available. On a narrow terminal the panels stack vertically. Focus the tab bar
and use the left and right arrow keys to reach tabs outside the visible width.
The dashboard reports a connection failure when offline, but local operations
remain available. `firmware list`, `firmware select`, `firmware architecture`,
`firmware cfg`, `firmware reverse`, local `svd read` and the local
path-analysis commands work without pyGdbServer.
If the server disconnects, the dashboard reports the loss and remains available
for local analysis.
`firmware candidates` and `firmware dump` still require a connected target;
`firmware suggest` requires a server connection for agent context. Submitting
a command or agent request selects **Output** so
its response remains visible. `--firmware-workspace DIR` selects the local
workspace until a named project is selected; a selected project uses its own
`firmware/` directory.
Use `firmware del IMAGE_ID` to remove one image and its saved analyses and
artifacts. An image referenced by the selected project's firmware association
or saved reverse review cannot be removed. Use `project del NAME` to remove a
named project and all of its project-local data, including its firmware
workspace; deleting the active project closes it first.

### Example: capture a target's declared Flash

Start the dashboard with a compatible local Ghidra installation:

```console
silicore-dashboard ws://localhost:1234 \
  --firmware-workspace ./firmware-workspace \
  --enable-ghidra --ghidra-home /opt/ghidra
```

In the dashboard command prompt, with the target halted:

```text
memmap discover --verify
memmap show
firmware candidates
firmware dump 0
firmware list
firmware analyze IMAGE_ID
firmware correlate IMAGE_ID ghidra-v1.json ./stm32u5.svd
```

Replace `0` with an index actually reported as **qualified**, `IMAGE_ID` with
the identifier printed by `firmware dump`, and the SVD path with the correct
local device file. Endpoint verification is not proof that the entire Flash
range exists. Dumping is explicitly requested, block reads may fail, and the
manifest records missing ranges rather than inventing bytes. Analysis cannot
recover code from unreadable regions. For a dump lacking sufficient
architecture metadata, restart with the correct `--ghidra-language`, for
example `--ghidra-language ARM:LE:32:v8-m` only when appropriate for the
actual target.

### Example: analyze an ELF or BIN without a target

For an ELF without Java or Ghidra, start the dashboard normally. Angr and
Capstone are installed by default. Import and analyze the image:

```text
firmware import ./build/firmware.elf
firmware analyze IMAGE_ID
```

Open the saved result in the reverse view. The angr inventory is incomplete,
does not export memory references or track data flow, and does not provide
decompilation. Its saved limitations must accompany its evidence. For an ELF
with Ghidra's interactive function listing and decompiler, start the dashboard
with `--enable-ghidra` as above, then enter:

```text
firmware import ./build/firmware.elf
firmware list
firmware analyze IMAGE_ID
firmware functions IMAGE_ID Reset
firmware decompile IMAGE_ID 0x08001000
```

Use the address of an actual listed function in place of `0x08001000`.
For a raw binary, the default angr provider can infer a Cortex-M candidate or
request an explicit architecture selection:

```text
firmware read ./firmware.bin --address 0x08000000
firmware list
firmware select 1
firmware architecture
svd read ./device.svd
firmware reverse
```

The inferred architecture and entry point are hypotheses, not proof. For
Ghidra's interactive capabilities, provide a language appropriate to the
binary:

```console
silicore-dashboard --enable-ghidra --ghidra-home /opt/ghidra \
  --ghidra-language ARM:LE:32:v7 --firmware-workspace ./firmware-workspace
```

```text
firmware read ./firmware.bin --address 0x08000000
firmware list
firmware analyze IMAGE_ID
firmware resolve-indirect IMAGE_ID
firmware correlate IMAGE_ID ghidra-v1.json ./stm32u5.svd --include-indirect
```

The address and language above are examples, not defaults to assume. The
numeric index displayed by `firmware list` can replace `IMAGE_ID` in these
commands; UUIDs remain valid. The selected firmware is used by subsequent
firmware analysis commands when `IMAGE_ID` is omitted; explicit IDs remain
available. The optional indirect scan reconstructs addresses from static data
and snapshot values; it is bounded and may miss accesses. ELF, BIN and dump identities
are checked against saved analysis before review. Existing saved results can
be reviewed without enabling Ghidra. Importing and inspecting an image does
not establish that a connected target runs that image.

### Inspect firmware and name functions

Run `firmware reverse IMAGE_ID` to reconstruct the call tree without a target.
To also correlate MMIO accesses and suggest hardware names, first load an SVD
using `svd read FILE` offline or `svd load` when connected. Without an SVD,
the dashboard explicitly reports that correlation is unavailable. A valid
saved analysis is reused; otherwise the selected provider analyzes the image.
A selected firmware can omit the ID.
Output reports when the reverse starts, its analysis and SVD/MMIO stages, and
when it finishes. Firmware and SVD commands submitted while another such command
is running are queued in submission order.
`firmware cfg IMAGE_ID` merges angr call candidates into the existing tree
without discarding its names or SVD/MMIO findings; CFG-only functions are not
automatically rescanned for MMIO.
The connected target SVD is obtained from the server, not its filesystem path;
after disconnecting, load a local SVD to start another reverse.

The **Firmware** tab shows the static call tree and the image manifest. Its
root identifies an ELF entry, an operator-selected entry, an unverified
Cortex-M vector-table candidate, or an unknown entry. Expanding nodes shows
known calls, with explicit cycle and depth limits. Hardware-derived names are
proposals marked with confidence and their original function names; they do
not overwrite approved names. Recognition uses bundled hardware rules, or the
configured skills directory, even without an LLM. Editable installations use
the rules in their source tree. If rules are unavailable, the dashboard reports
this and still performs MMIO correlation.

Before a reverse is loaded, the tab instead displays the acquisition,
selection, SVD loading and reverse commands. To navigate the tree, press Tab
to focus it, Up/Down to move, and Space to expand or collapse a call.

The tabs show:

- **Firmware**: reconstructed call tree, manifest, artifacts, regions, unreadable
  blocks and hashes.
- **Symbols**: filter by name or hexadecimal entry address, select a function,
  inspect its instructions, calls, recovered CFG blocks and recorded LLM
  interpretations, and save an auditor-selected local name and note. The original
  function name remains visible, and the local name can also be used in the filter.
- **Devices and registers**: SVD-correlated peripheral and register activity per
  function, together with recorded LLM interpretations of peripherals.

The Evidence, Proposals, Approved and Agent review tabs are temporarily absent.
Existing records remain in their journals and annotation files; they are not deleted.
For example, ask the agent to analyze the dumped image, correlate it with the
loaded target SVD, and explain functions that configure `GPIOA`. After approval
of evidence disclosure, the agent can use `firmware_record_conclusion` to record
each interpretation against an exact function entry or peripheral. Load the same
image and SVD in **Firmware**: **Symbols** and **Devices and registers** refresh as
conclusions arrive. Each entry is explicitly an unapproved LLM interpretation,
with its evidence, confidence, date, provider, session and context. The newest
entry and prior, potentially contradictory entries are retained. A different or
unloaded SVD is marked historical, not treated as the loaded snapshot. Function
name suggestions are not applied automatically. Inspect the register evidence
and conversation output; if a suggestion is supported, enter the
chosen name and rationale in **Symbols**.

The agent must actually call the recording tool: ordinary responses and older
conversation text are not mined for conclusions. The views state when no
structured conclusion is recorded; failed tool calls are reported in the agent
transcript. The model may omit a call, so the views are not guaranteed to contain
every conclusion from the conversation. The journal, conclusions and local names
persist in the selected named project, or in the file supplied by
`--llm-store FILE` when no named project is selected; otherwise they are lost
when the dashboard closes. Protect that SQLite
file: it contains conversation data, including potentially sensitive evidence.
Names and notes are bound to the exact saved analysis, SVD and indirect-scan
digests; changed inputs require a new review. Recorded LLM conclusions are
bound to the saved analysis digest and, when used, the canonical SVD model digest;
they never modify Ghidra, approved annotations or local auditor names.

**Symbols** entries are kept in the SQLite journal and do not modify Ghidra.
Before saving a local symbol against a target SVD, the
dashboard rechecks the target context and SVD digest. Static references and field candidates do not
prove that a register or field is accessed at runtime. Rule matches and
confidence are interpretations, not proof of a function's role.

### Optional documentation-assisted interpretation

To ask an enabled agent for an interpretation with local skills and
pyGdbKnowledge, start with the appropriate provider and knowledge service:

```console
silicore-dashboard ws://localhost:1234 --llm openai --llm-skills \
  --knowledge-url http://127.0.0.1:8081
```

Configure the provider as described in [LLM usage](llm-usage.md), then, with
the dashboard connected, request a single function:

```text
firmware suggest IMAGE_ID ghidra-v1.json ./stm32u5.svd 0x08001000
```

The command discloses the selected function's static evidence to the
configured model and asks it to consult the skills and relevant documentation.
Review its citations and distinguish facts, interpretations and hypotheses;
LLM suggestions are display-only and are not automatically approved. See
[firmware acquisition and analysis](firmware-analysis.md) for precise
prerequisites, privacy implications, supported formats and limitations.

## Workspace file transfers

Enter `upload <file>` to copy a local file into the server workspace,
preserving its basename. The local path is unrestricted, but the resulting
server-side name must be a plain file name of at most 128 characters without
directory separators; uploads cannot target any other server directory.
Uploads support binary files up to 5 MiB and replace existing files. Enter
`download <server-file> [local-dir]` to copy a workspace file to a local
directory; the server-side name follows the same rules. Downloads use bounded
chunks and can transfer files larger than the upload limit. Enter `ls` without
arguments to display only the direct contents of the server workspace;
directory names are shown with a trailing `/`, but their contents are not listed.
Enter `erase <server-file>` to delete one workspace file using the same filename
rules. Deletion is not recursive and cannot be undone. Directories cannot be
deleted; symbolic links are removed without following their targets. Agent use
requires auditor approval. Quote paths containing spaces. None of these
commands interacts with GDB or OCD; the dashboard's existing periodic
target-status polling remains unchanged.

```console
upload firmware.elf
upload "local files/device.svd"
download memory.bin ./dumps
ls
erase obsolete-dump.bin
```

## Working with projects

A project gives the session the software identity of the firmware under
inspection: the RTOS build, its components, their declared revisions and the
SHA-256 digests of the transferred artifacts. Load a project from the
**client workstation** with the `project` command:

| Command | Purpose |
| ------- | ------- |
| `project <path> <type> [--workspace <path>]` | Load a local Camelot project (`camelot`) or Zephyr build directory (`zephyr`). Transfer the manifest-declared artifacts and load the RTOS project in GDB. Record software identity and SHA-256 digests. The optional Zephyr workspace authorizes only build-declared source roots inside that client boundary. |
| `project create NAME VERSION` | Create and select a named project from the currently loaded RTOS project. |
| `project list` | List named projects, including when offline. |
| `project show` | Display the selected project's historical RTOS metadata. |
| `project threat help` | Show the project threat-model configuration commands. |
| `project show-threats-model` | Display the selected threat model and its latest revision, or report that none is selected. |
| `project select-threat-model ID` | Select an existing model for the named project's RTOS; later revisions become current automatically. |
| `project select NAME` | Select a named project and restore its local state without contacting the server. |
| `project close` | Leave the selected project and return to the standalone firmware workspace. |
| `project history [OFFSET]` | Browse recorded manual and agent firmware/SVD operations, 100 at a time. |
| `project export-history FILE` | Export that history as JSON without overwriting an existing file. |
| `project reload NAME` | Select a named project and reload its RTOS project, revalidating any saved source workspace; requires a server connection. |
| `project firmware` | List declared project ELFs, matching firmware images and saved link statuses. |
| `project firmware-import KIND COMPONENT ARTIFACT` | Import one declared ELF into the selected project's firmware workspace; does not analyze or link it. |
| `project firmware-link KIND COMPONENT ARTIFACT IMAGE_ID [PROVIDER]` | Record an explicit ELF/image association and optionally bind a saved analysis snapshot. |
| `project firmware-functions LINK_ID [OFFSET]` | List a page of functions from the association's unchanged analysis. |
| `project firmware-exchange LINK_ID LAYOUT_TASK` | Compare a linked Camelot application ELF with a selected task's layout and transferred kernel configuration. |
| `project firmware-review LINK_ID [FUNCTION_ADDRESS]` | Open the exact linked analysis in the interactive reverse view. |
| `project import-llm FILE` | Explicitly import a legacy conversation journal into the selected project's empty conversation journal. |

For example:

```text
project "/absolute/path/to/sample-project" camelot
project create sample 1.0
project list
project select sample
```

Names contain only ASCII letters, digits, `-` and `_`, start with a letter or
digit, and have at most 64 characters. Each project has a private directory
`~/.silicore-toolkit/projects/NAME/`, containing `project.sqlite` for the
product journal, threat models, conversations, dossiers and manual firmware/SVD
operations; `firmware/` holds its images and analysis, and `svd/` its local SVD
copies. The **Project** tab selects and actively reloads projects; it
can also create a project with an initial threat model. A new project never
overwrites an existing directory.

Selecting restores the selected firmware, last reverse, reconstructed MMIO
references, hardware naming rules, CFG contributions, SVD, product and
conversation state, and historical RTOS metadata. Analysis inputs and local
SVD copies are verified before display; missing or changed data are reported.
A target-derived SVD is historical and does not establish the current target's
identity. Manual firmware and SVD command results are recorded in the project
SQLite database, including when no audit or LLM is active; agent tool results
remain in the project conversation journal. `project close` returns to the
standalone workspace without copying data between projects. Provider analyses,
indirect scans and CFG contributions also retain content-addressed snapshots;
these consume additional disk space but preserve earlier results when a later
analysis replaces the active one.

Selecting does **not** load GDB, verify the
connected target or reauthorize source access. Use `project reload NAME` or
the **Project** tab to transfer the saved RTOS project and revalidate the
previously authorized source workspace. Alternatively execute `project <path>
<type> [--workspace <path>]` again. Source disclosure to a model still requires
provider consent. None of these operations establishes that the target runs the
transferred artifacts. If transfer fails after selection, the selected project
remains historical and the error is reported.
End the agent session with `/end` and stop an active audit dossier before
switching projects. A nonempty in-memory conversation journal cannot be
discarded by switching projects; create or load a project before using it.
The former `project --...` spellings remain accepted for compatibility.

To connect a declared project ELF, import it into the selected project's firmware
workspace with `project firmware-import`, optionally run
`firmware analyze IMAGE_ID`, then inspect and select the intended candidate:

```text
project firmware
project firmware-import application hello output/build/camelot_private/hello.elf
firmware analyze IMAGE_ID
project firmware-link application hello output/build/camelot_private/hello.elf IMAGE_ID ghidra
```

Replace the component, artifact path, image ID and optional provider with values
from your project and inventory. Only a complete ELF digest match can be linked; duplicate
matching images are shown separately and are never selected automatically. An
association without a provider identifies an image but not an analysis.
The import command does not run analysis or create a link; analyze the resulting
image separately if desired, then explicitly create the association.
If the source ELF changes during the copy, the imported image is retained for
inspection but the command reports the mismatch and does not create an association.

Links are retained in the project database and rechecked when the inventory is
requested. The local project ELF may be current, changed, missing or unavailable;
the image or saved provider result may also be missing or changed. A replaced
analysis is not silently substituted for the recorded snapshot. Checking the local
ELF reads it under the saved project root but does not restore source access.
An invalid image is listed as unavailable with its reason; its links are refused,
while other valid project images remain available for linked review and evidence.
These links establish neither target identity nor that the sources built the ELF.
During an active dossier, creating a link also records its provenance in the
session journal. Existing links remain available offline. The agent can request
the paginated `project_details` section `firmware_links`; each link includes
its current artifact and analysis status. A reloaded historical project does
not grant source access or imply an active target context.

Attach a saved association as product evidence using:

```text
audit product attach project-firmware LINK_ID
```

The attachment rechecks the exact link and its selected analysis, and refuses
changed or unavailable inputs. It records the link ID, component, ELF path and
digest, image ID, and optional provider and analysis digest. An image-only
association creates firmware evidence; a provider association creates analysis
evidence. The result is a historical snapshot, not proof of target identity,
source authorization, source build provenance or complete analysis.

To navigate from an association to functions and attach a specific instruction:

```text
project firmware-functions LINK_ID
project firmware-review LINK_ID [FUNCTION_ADDRESS]
audit product attach project-correlate LINK_ID FUNCTION_ADDRESS INSTRUCTION_ADDRESS
```

An associated provider result is required, and its digest and the ELF association are checked again during each
operation. The instruction must belong to the selected function. Add `--svd
FILE` for an optional local SVD, or `--source PROJECT_PATH` to record the digest
of an explicitly selected source whose name matches a DWARF location. Source
access requires the matching actively transferred project; reloading historical
metadata does not authorize sources. The resulting evidence retains the project
link, component and ELF path and digest, image and analysis identities, and
instruction/DWARF details. None of these links proves execution or a source build.
The agent can request `project_firmware_functions` for paginated function names
after auditor approval, including after offline project reload; it uses the
recorded analysis rather than a replacement.

For Camelot application links, `project firmware-exchange LINK_ID LAYOUT_TASK`
compares the ELF exchange bounds with the explicitly named layout RAM region and
the kernel's configured exchange size. The agent can request the equivalent
`project_camelot_exchange` tool with auditor approval. Layout and configuration
bytes must still match their transferred digests; mismatches between their
values and the ELF are reported separately. Select the exact layout name:
it can differ from the declared component name. This selection does not prove
their identity or a common build, and the result does not verify the live target.

The linked reverse review command revalidates the association and displays its project, component
and digests. An optional function address must identify exactly one function.
Opening uses static analysis only: it clears previous SVD selections and does
not contact the target or authorize source access. The displayed review is a
snapshot and may subsequently become stale; its association is checked again
before saving a local name. Loading an image manually opens a
separate review without project-link provenance.

Older conversation journals are not imported automatically. After selecting a
new project, use `project import-llm FILE`. The destination conversation
journal must be empty; the import can be
performed only once and the source is read-only. Conversation imports preserve
historical contexts, dossiers and annotations,
but do not copy firmware images. Import those images separately. The legacy
`--llm-store` option remains available outside a named project; switching to a
named project does not merge its contents.

The project path refers to the client workstation; the server need not have
access to that directory. The client validates the project type against the
shared registry, uploads the declaration and every manifest-required build
artifact, then commits the transfer so GDB selects the RTOS and loads the
project. Every uploaded file is recorded with its size and digest, and the
project's software identity feeds the audit context below.

For Zephyr, use `project /absolute/path/to/zephyr-workspace/build zephyr`.
Build identity and artifact digests enter the same audit context. To expose
application, kernel and module sources to an LLM agent, explicitly add
`--workspace /absolute/path/to/zephyr-workspace`; see
[Zephyr support](rtos-zephyr.md#remote-client-and-audit-context).

`rtos load-project --from <path>` entered at the command prompt is executed by
GDB on the **server**, so that path is resolved in the server's filesystem,
not the client's. Use it when the project is available to the server, for
example through a shared mount; use `project` for a client-local project.
There is no implicit transfer or path translation in the native GDB command,
which remains usable unchanged without pyGdbServer. See
[projects on a remote client](rtos.md#projects-on-a-remote-client) and the
[RTOS RPC protocol](server-api.md#remote-rtos-projects).

## Audit mode

The audit context aggregates what the session knows about the project and the
target: project identity, RTOS, execution state, cores, SVD metadata and
server session. Two command-prompt commands display and export it:

| Command | Purpose |
| ------- | ------- |
| `audit` | Refresh the audit context from server status queries and display its summary: project, RTOS, execution state, cores, SVD metadata and server session. Missing information includes an unavailability reason. |
| `audit FILE` | Also save the complete context as local JSON, replacing `FILE` if it exists. This export is **not masked**; protect it like other audit data. |

For example:

```text
project "/absolute/path/to/sample-project" camelot
audit
audit "audit context.json"
```

Beyond single snapshots, the dashboard can record a continuous **audit
dossier**. Start the dashboard with `--llm PROVIDER`, create or load a named
project (or use the legacy `--llm-store FILE`), then use:

```text
audit start "Firmware review"
audit status
audit stop
audit --export report.json
```

The dossier starts at `audit start`, not at the beginning of the conversation.
It includes target snapshots, observed agent messages and tool results, approval
decisions, and manual commands and their outcomes. `/new`, `/compact` and
`/resume` do not end the dossier. After restarting with the same database, use
`audit resume ID` to reattach an open dossier; the unobserved interval is
reported as a gap. `audit --export FILE --id ID` selects a particular dossier,
and exporting an open dossier produces a provisional report. `audit` and
`audit FILE` still show and save single snapshots.

The report is validated against the installed package resource
`silicore_dashboard/schemas/audit-report-v1.schema.json`.
Recognizable secrets are masked by default using the configured rules, even in
LLM test-data mode. Review the export before sharing: masking is best effort
and does not remove all target data, source content or paths. Use `--raw` only
when the recipient may see the unmasked data. PDF generation is separate.

## Product assurance

### Threat-model assumptions

Use `project threat` to configure the selected named project's threat models.
Models, element identifiers, selections and all revisions are stored in the
project's `project.sqlite` and can be reopened offline in another session:

```text
project select sample
project threat create apps "Application assumptions" --select
project threat inventory
project threat set component:2 --trust untrusted --control controlled
project threat set elf:4 --fallible yes
project threat add input console --kind uart
project threat add component sensor --kind driver
project threat add task hello-task
project threat bind task:7 component:2
project threat show
project threat history
project threat history show 1
project threat history restore 1
```

The numeric identifiers above are examples: use the IDs shown by `inventory`.
Identifiers are retained across revisions, reloads and duplicated models, and
are not reassigned to a different element after restoring an older revision.
`show` displays only the selected model's latest revision; `history show`
inspects an older revision, and `history restore` appends a new revision
without changing history. `project threat list`, `select ID`,
`duplicate ID NAME`, and `diff REVISION REVISION` manage alternative models.
Append `--expect REVISION` to a modification to reject it if the selected
model has changed since that revision.

The independent attributes are `--trust trusted|untrusted|unknown`,
`--control controlled|not_controlled|unknown`, and
`--fallible yes|no|unknown`. Unspecified attributes are unknown. Binding a task
to a component is an auditor declaration; it does not automatically classify
the task or prove its runtime identity. `unbind task:ID` removes a binding;
`remove` removes an input, task, ELF, or unreferenced manually declared
component from the current revision. Declared project components cannot be
removed. Older revisions remain available.

`inventory` reports declarations not yet represented in the model. For
legacy models or after reloading changed project metadata, `project threat
upgrade` adds missing components and ELF identities in a new revision, without
copying assumptions from changed artifacts. ELF identities include their
component, path and recorded digest; changed or unavailable digests are shown
explicitly. These are historical project metadata, not verification of local
files or of the running target. No RTOS-specific defaults are applied by
`project threat create`.

After loading an RTOS project, use **Create project** in the central **Project**
tab. Enter its name and version and select default assumptions or compromised
applications. Creation stores and selects an `initial` threat model in the
project's journal. Use the prompt to inspect or modify existing models. Each
edit creates a new revision. If model creation or selection fails after project
creation, the error is reported; create or select the model through the prompt.
Projects created with `project create` and older projects have no selection
until an auditor selects one.

A project's journal can retain multiple versioned threat models. Create a
model directly from a local RTOS declaration without connecting to a target:

```text
project select sample
audit product threat create apps "Compromised applications" camelot "/path/to/project" --compromised-applications
audit product threat show apps 1
audit product threat bind-task apps 1 hello-task hello
audit product threat show apps 2
audit product threat set apps 2 application hello trusted unknown
audit product threat duplicate apps 2 alternative "Alternative assumptions"
audit product threat list
project select-threat-model apps
project show-threats-model
```

Quote names and paths containing spaces. The optional
`--compromised-applications` assumes that declared applications are untrusted
and attacker-controlled; without it their trust and control remain unknown.
The Camelot and Zephyr kernel components are initially trusted, while their
attacker controllability remains unknown. The project declaration filename and
SHA-256 are retained in the model; this does not establish what is running.

`bind-task` is an explicit auditor-supplied relationship, not detection of a
task or proof that it is compromised. Only declared applications can be bound.
The displayed task assumptions follow the bound application's classifications.
This legacy view derives classifications from the application; it does not
display the independent task attributes configured with `project threat`.
Use `unbind-task ID VERSION TASK` to remove a relationship. Component `set`
accepts trust `trusted`, `untrusted` or `unknown`, and controllability
`controlled`, `not_controlled` or `unknown`. Each change creates a new revision;
the supplied version must still be current. Older revisions and duplicates remain
available after reloading the project.

The selection persists with the named project and follows the selected model's
latest revision, including changes made after selection. The LLM can request
the current model as project context; it is not automatically bound to
findings, campaigns, reports or dossiers. The commands do not automatically
import tasks or verify the project against the target.

### Product journal

Within a named project, `audit product` uses the project's SQLite journal.
Product operations do not require `--llm-store`, Ghidra, an agent or a
connected target:

```text
project select sample
audit product attach manifest camelot /path/to/project
audit product attach document controller "update policy.pdf"
audit product requirements
audit product evidence
audit product review update satisfied 2 reviewer "Approved procedure for this release"
audit product assess
audit product coverage
audit product findings
audit product report release.json
```

Use `audit product help` for all arguments. `attach manifest` reads only the
declaration. With a loaded `project`, `attach project` references transferred
artifact hashes and `attach sources` records declared local roots, not their
contents. `attach target LABEL` refreshes status over RPC and records digests
and unavailable sections, not the underlying observations. The label is not a
verified hardware identity. Retain the original evidence separately.

After `firmware import`, use `audit product attach firmware IMAGE_ID COMPONENT`
for an ELF or BIN. `audit product attach analysis IMAGE_ID COMPONENT ghidra`
references an existing validated provider result. Neither operation establishes
that the device runs that image. `attach test COMPONENT FILE` records a
qualification report by hash. No file watcher is involved: reattach changed
inputs explicitly. Every attachment marks previous decisions stale. Use the
candidate record numbers in `assess` for fresh reviews. The most recent record
for a category and source supersedes earlier ones. `not_satisfied` creates a
current finding; `not_applicable` also requires a justification and evidence.
Reviewer names are operator declarations, not authenticated signatures.
The report records `controls_catalogue_version`: loading an older project
replays its evidence and decisions against the installed catalogue, which can
change the displayed assessment. Preserve earlier exported session reports to
retain their original catalogue and assessment.

To bind a finding to an instruction already present in the selected provider
result, attach it before recording a note:

```text
audit product attach instruction IMAGE_ID COMPONENT ghidra 0x8001000 0x8001002
audit product attach instruction IMAGE_ID COMPONENT ghidra 0x8001000 0x8001002 device.svd
```

Function and instruction addresses must match the verified snapshot. The
optional local SVD adds static register matches, mapping confidence and
unmatched references, along with the SVD digest. It does **not** establish
that the SVD matches the target, or that the instruction executed. The record
retains the function, instruction and SVD information for later review and
can be selected as evidence for a human finding on `analysis`. Reload the
project and inspect `audit product evidence` to retrieve record IDs.
As with all product inputs, changes are not watched: reattach a changed
analysis or SVD and review stale findings.

For an imported ELF, use the same verified reverse snapshot to retain symbol
and DWARF line-interval evidence, optionally together with MMIO references and
an explicitly selected source from the loaded project's authorized roots:

```text
audit product attach correlate IMAGE_ID COMPONENT ghidra 0x8001000 0x8001002 --svd device.svd --source src/example.c
```

The source path is project-relative (or starts with an authorized source alias).
DWARF filenames and directories are untrusted metadata, never file permissions.
The source file's SHA-256 records its contents at attachment time; matching a
name does not establish that it was used to build the ELF. DWARF and symbol
results are bounded and may be absent, ambiguous or truncated; inspect their
limitations. This is static evidence, not proof of execution or target identity.

To retain an already approved `firmware_identity_check` result, export the active
dossier with `audit --export report.json`, find the sequence number of its
`llm_tool_result` event, then enter:

```text
audit product attach identity IMAGE_ID COMPONENT RESULT_EVENT
```

The attachment requires an unredacted, untruncated result and its matching call
in the active dossier. It matches the complete imported ELF SHA-256, preserves
the measurement, event, context, timestamp and verdict, and performs no new
target read. A verdict applies only to the compared regions at that time and
can cover multiple loaded ELFs; later reprogramming invalidates the observation.
Neither it nor the DWARF correlation makes a security decision for the auditor.

### Recording an observation

An observation is distinct from a compliance decision. For example, after
attaching document 2 in the example above, an auditor can record:

```text
audit product note update 2 reviewer probable medium high "Missing owner" "Release approval unclear" "Draft only" "Identify the approver"
audit product observations
audit product observation 4
audit product summary
```

Use `hypothesis`, `probable` or `confirmed`, followed by severity (`low`,
`medium`, `high`, `critical`) and confidence (`low`, `medium`, `high`).
The last four arguments are summary, impact, limitations and recommendation.
The evidence ID must be a current candidate for this requirement. The returned
record ID opens the observation together with its original evidence. New
attachments mark earlier observations stale without removing their history.
Recording a hypothesis never changes compliance. JSON `findings` continues
to list compliance gaps; `security_findings` lists all operator observations,
including stale ones. Framework labels are pointers, not certification results.
For new static analysis attachments, calls outside the reported function index
include external functions and are not a count of missing firmware functions.

For corroboration across evidence categories, use `1,2,3` instead of a single
ID in `audit product note`. The first ID remains the primary current candidate
for the requirement; the other distinct IDs must refer to current evidence,
but may belong to other categories (for example an ELF identity measurement).
Up to 32 references are retained. `audit product observation ID` includes all
supporting records; reopening and JSON/PDF export preserve them. Describe the
input/check/operation path and identity assumptions explicitly: a list of
references alone does not prove reachability or build correspondence.

Product reports and journals are private **unmasked** local files. Use new
filenames for reports; PDF export is included with the dashboard.
`audit product share on` adds only status counts to new agent sessions, in
addition to normal session context. `share off`, changing the selection or
recording a new action disables this for future sessions. Already disclosed
context is not revoked. This is documentary review, not certification.

### Draft evaluation reports

The `audit-report` skill guides the agent through an English PDF report using a
selected named project and its active audit. Start a recorded dossier and use
`audit product share tools`, then start a new agent session as below. Ask the agent
for an evaluation report and choose a new report version. Provide the exact LLM
model version, or explicitly state that it was not disclosed; the report records
the provider, configured or auditor-declared model identifier, and version source.
`report_prepare`, `report_snapshot`, and `report_generate` require explicit approval.

`report_prepare` freezes the project declaration, product journal, selected threat
model and audit events through a specific sequence in the project database.
`report_snapshot` exposes bounded pages of that exact snapshot before drafting.
`report_generate` creates a PDF and JSON manifest under
`reports/report-VERSION/` within that project, never replacing an existing version.
Both operations are recorded in the associated audit. Further events do not change
the snapshot; prepare another snapshot and choose a new version for an updated report.
`report_context` reloads the historical snapshot by report version, including after
the dossier is closed; it does not reconnect to the target, restore source access,
or change the selected threat model. Each page requires approval.

The PDF identifies product and audit-project versions separately and describes the
selected threat model as assumptions, not verified target facts. Chapters for
assessment work and findings remain placeholders. Optional English descriptions
may be supplied by the LLM, with their sources. The report identifies the use of
LLM assistance without marking descriptive material as an unconfirmed finding. These PDF and
manifest files are **unmasked**; the manifest contains the captured audit events and
product records. Review them locally before any disclosure. The existing
`audit product report` export remains available independently.

The assessment context records the observed core, SoC identification and its source,
SVD device, file path and SHA-256 when available. The file hash describes the file
at capture time; it does not prove that the loaded model came from the same bytes
if the file changed. Historical audits made before this metadata was captured show
explicit gaps. SVD metadata is not proof of the connected SoC. The auditor may
provide a physical equipment label, which is identified as a declaration.

### Reconstructing a product review

With `--llm PROVIDER`, load the named project and start recording **before**
starting the review:

```text
project select sample
audit start "Release review"
audit product share tools
/new
```

In the new agent session, request a documentary review. Each product tool
requires approval. `audit_requirements` returns controls and statuses;
`audit_evidence` returns candidate IDs, timestamps, categories, artifact
counts and limited descriptions (not files). `audit_propose` requires an
eligible ID, a confidence level, rationale and proposed observation. Its
result stays in the session journal, never in the list of human decisions.
For project-firmware evidence, `audit_evidence` also identifies the named project
and link ID as historical; use `project_details` to revalidate the association.
Optional `supporting_evidence_ids` are decimal strings referencing additional
current evidence. `audit_observation` reads an auditor-supplied recorded finding
ID with bounded historical evidence metadata and staleness, under the same
approval policy. It excludes the reviewer identity and does not expose file
contents. Use authorized investigation tools for the missing technical proof.
For instruction evidence the shared metadata also includes function and
instruction addresses, function and mnemonic names, register matches and
unmatched references; review the requested disclosure before approving it.
Review the draft and record any decision separately with `audit product
note` or `audit product review`. Reopen sharing and start a new agent
session after a product change. To finish:

```text
audit product share off
audit stop
audit --export session.json
```

In the exported events pair `manual_start` and `manual_result` by
`operation_id`. Successful product actions carry `data.product_audit` with
the revision and SHA-256 of the product snapshot. Opening a product or
starting/resuming a dossier with a selected product includes its full
history, **including earlier product records**, not earlier conversations.
Subsequent changes include the latest record. Correlate tool calls and
results by session and call ID; distinguish failed attempts from a returned
`pending_human_review` draft. Inspect `collection_gaps` before drawing
conclusions. Masking may change text; hashes identify the original snapshot.
Keep source artifacts separately. Without an active dossier only the product
journal retains product evidence and decisions, not a trace of every command.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| OCD fails to start | Executable path, board scripts, probe identifier, USB permissions and other processes using the probe. |
| Client cannot connect | Server startup completed, configured WebSocket host and port, and firewall rules. |
| GDB cannot import `pyGdbToolkit` or a dependency | Configure the trusted environment's `site-packages` through `gdb-args` with `-iex`; see [loading the module](using-gdb.md#loading-the-module). Restart the server/GDB afterward. |
| A command cannot read target memory | Target connection, selected core, halt state and debug-access restrictions. |
