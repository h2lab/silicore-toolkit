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

The left panel shows the active physical CPU core and its TCP endpoint above
the logs. Its core selector lists the discovered CPUs and selects through
`target.select_core`; it is disabled when inventory is unavailable. The display
refreshes periodically and after a `dap core` command. A failed selection restores
the confirmed active core and reports the error in the command-output panel.
`dap core list`, `dap core`, and `dap core <id>` are also accepted directly at
the command prompt for both pyOCD and OpenOCD.

Enter `help` in the dashboard prompt for the client commands, the available
pyGdbToolkit commands and subcommands, and links to the GDB and configured OCD
manuals. GDB CLI commands use `gdb <command>`; commands for the selected OCD use
`monitor <command>`.

The command prompt retains the last 40 submitted commands. Use `Up` and `Down`
to browse them; enter `history` to list the retained commands in the output
panel. This history is local to the client session.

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

For example:

```text
project "/absolute/path/to/sample-project" camelot
```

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
dossier**. Start the dashboard with `--llm PROVIDER --llm-store FILE`, then
use:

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

## Troubleshooting

| Symptom | Check |
| --- | --- |
| OCD fails to start | Executable path, board scripts, probe identifier, USB permissions and other processes using the probe. |
| Client cannot connect | Server startup completed, configured WebSocket host and port, and firewall rules. |
| GDB cannot import `pyGdbToolkit` or a dependency | Configure the trusted environment's `site-packages` through `gdb-args` with `-iex`; see [loading the module](using-gdb.md#loading-the-module). Restart the server/GDB afterward. |
| A command cannot read target memory | Target connection, selected core, halt state and debug-access restrictions. |
