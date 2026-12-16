<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# Server JSON API

`pyGdbServer` exposes the supervised debug session to clients through a
JSON-RPC API. This chapter is the protocol and method reference used by
silicore-dashboard and by custom automation clients. Server startup and
configuration are covered in the [server reference](pygdbserver.md); the
terminal client is covered in
[using the server and the dashboard](server-dashboard.md).

## Protocol

The API is **JSON-RPC 2.0 over RFC 6455 WebSocket**. One WebSocket text message
contains one request, response, or notification. UTF-8 JSON binary messages are
also accepted. The maximum message size is 8 MiB.

```json
{"jsonrpc":"2.0","id":1,"method":"command.execute","params":{"command":"lscpu"}}
```

```json
{"jsonrpc":"2.0","id":1,"result":{"class":"done","record":"done","output":["Cortex-M CPU report\n"]}}
```

A request without `id` is a notification and receives no response. Standard
codes `-32700`, `-32600`, `-32601`, and `-32602` describe protocol errors;
`-32000` describes process or command failures.

## Methods

### `command.execute`

Runs a pyGdbToolkit or GDB CLI command. Commands are serialized. Optional
`timeout` is limited to 300 seconds.

```json
{"jsonrpc":"2.0","id":2,"method":"command.execute","params":{"command":"fault_info"}}
{"jsonrpc":"2.0","id":3,"method":"command.execute","params":{"command":"gdb info registers"}}
{"jsonrpc":"2.0","id":4,"method":"command.execute","params":{"command":"monitor reset halt"}}
```

The `gdb ` prefix is removed. `monitor` is forwarded unchanged to the OCD.
Commands without a prefix are resolved by GDB, including toolkit commands.
QEMU monitor requests use the checked HMP backend described above; other
backends retain their existing forwarding behavior.
This includes every `memmap` operation: discovery, verification, baselines,
sampling, display, help and JSON report export. It uses the same
`command.execute` route, not a dedicated `memmap.*` execution API. For example:

```json
{"jsonrpc":"2.0","id":25,"method":"command.execute","params":{"command":"memmap discover --verify","timeout":60}}
```

`memmap` also appears in `toolkit.commands` and `toolkit.help`. See
[memory mapping](memmap.md) for the confidence model and sampling safeguards.
Execution commands such as `continue` may return before later breakpoint output.
For example, `rtos showsched 8` arms a trace and `gdb continue` resumes the
target; when tracing completes, the Rich chart arrives asynchronously as a
`log.event` notification and is shown in the dashboard's command-output pane.

### Firmware acquisition

These read-only methods support the dashboard's explicit Flash acquisition
workflow. They require a connected, stopped GDB target. The server does not
accept arbitrary target addresses: `firmware.dump.read` names a region index
and offset from a fresh `firmware.dump.candidates` result.

#### `firmware.dump.candidates`

Parameters: optional `timeout` (at most 300 seconds). The GDB-side toolkit
returns only `flash` ranges declared by the GDB server. Each range is eligible
only if its first and last byte are readable and it does not overlap another
declared range or a loaded SVD register envelope. Endpoint samples are not
proof that the full region is present or readable.

```json
{"jsonrpc":"2.0","id":40,"method":"firmware.dump.candidates","params":{}}
{"jsonrpc":"2.0","id":40,"result":{
  "schema_version":1,
  "context_token":"<64 lowercase hex characters>",
  "target":{"architecture":"armv7-m","fingerprint":null},
  "regions":[{
    "index":0,"start":134217728,"end":135266304,"kind":"flash",
    "source":"gdb-server","name":"FLASH","qualified":true,
    "qualification":"server-declared Flash with readable first and last byte samples"
  }]
}}
```

The context token binds the result to the selected inferior, thread, endpoint,
architecture and declared regions. A new candidate request invalidates the
previous token.

#### `firmware.dump.read`

Parameters: `context_token`, `region_index`, `offset`, `size`, and optional
`timeout`. `offset` is relative to the selected region; `size` is between 1
byte and 1 MiB. Requests outside the qualified range, stale tokens, or a
changed target context are errors. Read failures within an otherwise valid
request return `status: "unreadable"` with the requested address, size and
error; successful reads return exact base64 bytes. The dashboard persists only
successful blocks and records failed ones in the versioned image manifest.

```json
{"jsonrpc":"2.0","id":41,"method":"firmware.dump.read","params":{
  "context_token":"<candidate token>","region_index":0,"offset":0,"size":1048576
}}
```

This API does not write target memory, scan address space, read peripheral
registers or replace unreadable data with placeholders. The dashboard dumps
one explicitly selected region at a time and enforces a 512 MiB region limit.

### `mi.execute`

Runs a raw MI command, which must start with `-`.

```json
{"jsonrpc":"2.0","id":5,"method":"mi.execute","params":{"command":"-data-list-register-names"}}
```

### Remote RTOS projects

These methods load a complete RTOS build context from a remote client's
filesystem without mounting it on the server. They do not flash the target.
Camelot and single-image Cortex-M Zephyr builds are supported. The existing GDB command
`rtos load-project --from <path>` continues to refer to the GDB host's filesystem.
The silicore-dashboard `project <path> <type>` command uploads from the client's filesystem.
Its optional Zephyr `--workspace <path>` authorizes source aliases **only on the
client**; the server protocol and four-artifact manifest are unchanged.

#### `rtos.project.begin`

Parameters: `name` (1-64 ASCII letters, digits, `_` or `-`, starting with a
letter or digit), `rtos` (`"camelot"` or `"zephyr"`).

```json
{"jsonrpc":"2.0","id":30,"method":"rtos.project.begin","params":{"name":"build-1","rtos":"camelot"}}
```

Returns `name`, `rtos`, `manifest` and `limits`. The manifest contains
`project_file` (the provider's declaration path), `required` (exact relative
file paths) and `required_patterns` (each must match exactly one uploaded file).
Upload the declaration first; for Camelot this is `project.toml`, whose completed
contents expand `required` to include the declared applications' linked ELFs.
No sources or arbitrary build directories need to be sent. See
[Camelot project inputs](rtos-camelot.md#project-inputs). For Zephyr the declaration
is `build_info.yml`; it expands the manifest to exactly that metadata file,
`zephyr/zephyr.elf`, `zephyr/.config` and `zephyr/zephyr.dts`. See
[Zephyr build inputs](rtos-zephyr.md#build-inputs). Compilation paths in metadata
do not authorize filesystem or source access.

Names must be unique within the server instance; `begin` never overwrites an
existing transfer. Up to 16 projects are retained, each in a private temporary
directory beneath the server workspace. Uncommitted transfers can be aborted;
use a new name for each build loaded into GDB.

#### `rtos.project.put`

Parameters: `name`, `path` (canonical relative POSIX file path), `offset`
(decoded byte offset), `size` (total decoded file size, repeated unchanged
on every chunk), `content` (strict base64).

```json
{"jsonrpc":"2.0","id":31,"method":"rtos.project.put","params":{"name":"build-1","path":"project.toml","offset":0,"size":9,"content":"W2tlcm5lbF0K"}}
```

The example transfers the nine bytes `[kernel]\n`. The response contains
`path`, `next_offset`, `complete` and the current `manifest`. Continue from
`next_offset` until `complete` is true. Chunks must be contiguous, starting at
zero; duplicate, overlapping and out-of-order chunks are rejected, as are
changes to `size`. A completed file cannot be overwritten.

Limits (also returned by `begin`):

| Limit key | Value |
| --- | --- |
| `chunk_size` | 4 MiB decoded per request |
| `file_size` | 128 MiB per file |
| `project_size` | 512 MiB total declared file sizes |
| `project_file_size` | 1 MiB for the provider's project declaration |
| `files` | 256 files per project |
| `projects` | 16 retained projects |

These limits keep base64 requests within the 8 MiB WebSocket limit.
Zero-length files use `size: 0`, `offset: 0`, `content: ""`. Files are
published atomically only after all declared bytes arrive. An invalid
project declaration is rejected and may be sent again from offset zero.
Other incomplete transfers can be discarded with `abort`.

Only manifest paths are accepted. Absolute paths, parent/dot/empty components,
backslashes, drive prefixes, control characters, symlink escapes and unrelated
files are rejected. The generic flat `workspace.*` protocol is unchanged.

#### `rtos.project.commit`

Parameters: `name`, optional `timeout` (GDB command timeout, at most 300 seconds).

```json
{"jsonrpc":"2.0","id":32,"method":"rtos.project.commit","params":{"name":"build-1","timeout":60}}
```

The server checks that every required file is complete, including exactly one
generated kernel Kconfig. Validation failures do not change the active GDB
context; missing files can still be uploaded. After validation, files are
frozen, and a single serialized GDB Python operation selects the RTOS, loads
the staged project using the CLI's implementation and returns its snapshot.
Successful responses have the same shape as `rtos.status`.

GDB errors are reported explicitly (`-32000`), not as a successful unloaded
context. Selection and symbol loading have the same side effects as the
local CLI: an activation failure can clear the previous RTOS metadata and
leave already-added symbols in GDB; it does not roll back GDB symbol tables.
Failed activation can be retried with the identical frozen project. Frozen
projects cannot be changed or aborted, since GDB may reference their ELFs
even after a failure or another project is selected. They are retained until
GDB stops and are then cleaned up by the server.

#### `rtos.project.abort`

Parameters: `name`. Removes only an uncommitted staging project; returns
`{"name":"build-1","aborted":true}`. This allows transfer cancellation and
restarting under the same name without affecting the active RTOS context.

#### `rtos.status`

Parameters: optional `timeout`. Reads the actual GDB session, including
selection/loading performed through the local CLI or `command.execute`.
It does not access target memory, probe hardware, reread project files or
return Rich/ANSI output.

```json
{"jsonrpc":"2.0","id":33,"method":"rtos.status"}
{"jsonrpc":"2.0","id":33,"result":{"schema_version":1,"selected_rtos":null,"loaded":false,"project_path":null,"task_list":null,"scheduler_trace":null}}
```

Version 1 fields:

| Field | Meaning |
| --- | --- |
| `selected_rtos` | Selected RTOS name, or `null` |
| `loaded` | Whether the project path and decoded build context are available |
| `project_path` | Staged or local project root on the GDB host, or `null` |
| `task_list` | Cached static slots: `address`, `size`, `entry_size`, `slots`; or `null` when unavailable or not applicable |
| `scheduler_trace` | Active trace's `limit` and collected `elections`, or `null` |

Each task slot contains `index`, `address`, `task_name`, `text_address`,
`ram_address` and `metadata`. Addresses are JSON integers. Metadata arrays
are JSON arrays; HMACs remain hexadecimal strings. Empty slots have
`task_name: null`. This is cached **build-time** context, not live task
registers or scheduling state. `scheduler_trace.elections` reports only
observations already collected by an armed trace.
The loaded flag does not depend on the presence of a static task table:
implementations without static slots can expose a loaded build context with
`task_list: null`. Camelot continues to supply its decoded static slots.

Invalid parameters, manifests, transfer states or limits return `-32602`;
filesystem and GDB failures return `-32000`. Unknown parameters are rejected.
No authentication or new trust boundary is introduced: use the same protected
network/SSH tunneling setup as the existing debugging RPCs.

### `workspace.upload`

Installs a file in the server workspace: the working directory captured when
the server is created. `filename` is a plain file name of at most 128
characters, without directory separators or components (`.` and `..` are
rejected); `content` is strict base64-encoded binary data, limited to 5 MiB
before encoding. A `directory` parameter is rejected: uploads cannot target
any other server directory. Existing files are replaced atomically. This
method is independent of GDB and OCD.

```json
{"jsonrpc":"2.0","id":12,"method":"workspace.upload","params":{"filename":"example.txt","content":"aGVsbG8K"}}
{"jsonrpc":"2.0","id":12,"result":{"path":"/workspace/example.txt","size":6}}
```

### `workspace.download`

Reads a file from the server workspace in bounded chunks. `filename` follows
the same rules as uploads: a plain file name of at most 128 characters,
without directory separators or components. A `directory` parameter is
rejected, and files resolving outside the workspace (for example through a
symbolic link) are refused. `offset` is a non-negative byte offset and
`chunk_size` is limited to 1 MiB; the result reports the total file `size`
and the base64-encoded chunk `content`.

```json
{"jsonrpc":"2.0","id":14,"method":"workspace.download","params":{"filename":"example.txt","offset":0,"chunk_size":1048576}}
{"jsonrpc":"2.0","id":14,"result":{"filename":"example.txt","offset":0,"size":6,"content":"aGVsbG8K"}}
```

### `workspace.list`

Lists only the direct contents of the server workspace, without descending
into subdirectories. Entries are sorted by name and identify directories.
This method takes no parameters: omit `params` or use `{}`. Any non-empty
parameter object, including `directory`, is rejected with `-32602`.
This method does not send any GDB or OCD command.

```json
{"jsonrpc":"2.0","id":13,"method":"workspace.list"}
{"jsonrpc":"2.0","id":13,"result":{"path":"/workspace","entries":[{"name":"example.txt","is_directory":false}]}}
```

### `workspace.erase`

Deletes one entry from the server workspace, independently of GDB and OCD.
`filename` follows the transfer rules: a plain file name of at most 128
characters, without `/`, `\`, `.` or `..` directory components. No `directory`
or other path override is accepted. Directories cannot be removed and deletion
is never recursive. Symbolic links, including dangling links, are unlinked
without following or deleting their targets. A missing file, a directory or a
filesystem permission failure returns `-32000`; invalid parameters return
`-32602`. The optional `timeout` is accepted for agent-tool compatibility but
does not impose a server-side filesystem deadline.

```json
{"jsonrpc":"2.0","id":15,"method":"workspace.erase","params":{"filename":"example.txt"}}
{"jsonrpc":"2.0","id":15,"result":{"path":"/workspace/example.txt"}}
```

The agent's `workspace_erase` tool requires explicit, one-attempt auditor
approval through the client protection policy and gateway. The approval
displays the exact filename and persistent-change effect. Model claims of
approval are not accepted. Direct `erase` commands entered by the auditor in
the dashboard are executed without an additional confirmation.

File transfers, listings and deletions are confined to the server workspace,
but these methods still use the server process's filesystem permissions:
expose the API only to trusted clients.

### `server.status`

Returns process IDs, selected MI version, dynamic internal ports, API address,
readiness, and persistent log path.

```json
{"jsonrpc":"2.0","id":6,"method":"server.status"}
```

### `target.status`

Returns the selected GDB thread/core and its execution state (`running` or
`stopped`). The Access Port is included when pyOCD reports it in its startup
logs; otherwise it is `null`, not inferred.

```json
{"jsonrpc":"2.0","id":10,"method":"target.status"}
```

### `target.cores`, `target.core`, `target.select_core`

Discover physical CPU cores, report the active core, or select a core for the
shared GDB session. These methods use the same runtime as `dap core`:

```json
{"jsonrpc":"2.0","id":20,"method":"target.cores"}
{"jsonrpc":"2.0","id":21,"method":"target.core"}
{"jsonrpc":"2.0","id":22,"method":"target.select_core","params":{"core":1}}
```

`target.cores` returns `{"cores": [...]}`. The other two return `{"core": {...}}`:

```json
{"jsonrpc":"2.0","id":22,"result":{"core":{"id":1,"name":"rp2350.cm1","selected":true,"endpoint":"127.0.0.1:3333","inferior":1,"thread":2}}}
```

Each descriptor includes the physical `id`, server `name`, selection flag,
TCP `endpoint`, GDB `inferior` number and global GDB `thread` ID. Inferior/thread
fields are `null` when unavailable (in particular, a pyOCD core not yet attached).
The `core` parameter must be a non-negative JSON integer, not a boolean or string.
Invalid parameters return `-32602`; unavailable cores and failed connections
return `-32000`. The optional `timeout` is limited to 300 seconds.

With pyOCD, pyGdbServer starts on core 0's lowest port; core N uses
`gdb_port + N`. Additional sockets are attached lazily as separate GDB inferiors.
OpenOCD uses named hardware-core threads on its existing SMP connection.
Core selection does not explicitly reset or resume the target; a new GDB
attachment may halt a core according to the server configuration.

Selection applies to all clients sharing this server, including subsequent
register/memory commands and toolkit diagnostics. `target.status` reports the
selected physical core. Each selection RPC executes as one serialized GDB
operation, but separate requests from different clients can interleave.

The console equivalent remains available:

```json
{"jsonrpc":"2.0","id":23,"method":"command.execute","params":{"command":"dap core list"}}
{"jsonrpc":"2.0","id":24,"method":"command.execute","params":{"command":"dap core 1"}}
```

See [CPU core selection](dap.md#cpu-core-selection) for standalone GDB usage and
the opt-in RP2350 hardware tests. `dap select` still selects only an Access Port.

### `target.context`

Returns a versioned snapshot of the target identity, intended for an LLM agent
or any automated client. Collection never probes the target: it reuses what the
toolkit session already knows (architecture probe from `lscpu`, confirmed
`memmap discover` results, loaded SVD, selected core), host-side GDB state, and
the server configuration.

```json
{"jsonrpc":"2.0","id":30,"method":"target.context","params":{"timeout":10}}
```

```json
{"jsonrpc":"2.0","id":30,"result":{
  "schema_version":1,
  "context_id":"ctx-3f9a0c5be1d27a44",
  "mcu":{"value":"Raspberry Pi RP2350","source":"toolkit-discovery","unavailable_reason":null},
  "revision":{"value":null,"source":"architecture-probe","unavailable_reason":"target not identified yet; run 'lscpu'"},
  "architecture":{"value":"armv8-m.main","source":"gdb","unavailable_reason":null},
  "core_model":{"value":null,"source":"architecture-probe","unavailable_reason":"target has not been probed"},
  "cpuid":{"value":null,"source":"architecture-probe","unavailable_reason":"target has not been probed"},
  "gdb_byte_order":{"value":"little","source":"gdb","unavailable_reason":null},
  "debug_transport":{"value":"SWD","source":"configuration","unavailable_reason":null},
  "ocd":{"value":"openocd (openocd)","source":"configuration","unavailable_reason":null},
  "core":{"value":"rp2350.cm0 (id 0)","source":"debug-server","unavailable_reason":null},
  "memory_map":{"regions":[{"start":536870912,"end":537395200,"kind":"ram","source":"gdb-server","name":"SRAM","protection":"rw"}],
                "source":"toolkit-discovery","unavailable_reason":null},
  "svd_file":{"value":"/srv/svd/RP2350.svd","source":"svd","unavailable_reason":null}}}
```

Every fact has a `source`; an unknown fact has a `null` value and an
`unavailable_reason`. Sources and precedence:

| Fact | Sources, by precedence |
|---|---|
| `mcu` | Hardware-confirmed `memmap discover` fingerprint, then `target.mcu`, then the loaded SVD device name. |
| `revision` | Cached architecture probe (`unknown` is not reported), then `target.revision`. |
| `architecture` | Cached architecture probe, then the GDB inferior architecture. |
| `core_model` | Model identified by the cached architecture probe, only when its GDB access context is unchanged; otherwise unavailable. No additional target read is performed. |
| `cpuid` | Cortex-M CPUID from the cached architecture probe, only when its GDB access context is unchanged; otherwise unavailable. No additional target read is performed. |
| `gdb_byte_order` | Effective GDB `little` or `big` setting, queried without a target read. It is not proof of the hardware configuration; unavailable if GDB cannot report it. |
| `debug_transport` | `target.debug-transport`, then an explicit J-Link `-if` or OpenOCD `transport select` argument. pyOCD transports are not inferred. |
| `ocd` | `ocd-identifier` (or inferred backend) and executable name. |
| `core` | Selected core from the debug server, then the probed core name. |
| `memory_map` | Regions of the confirmed `memmap discover` report; unavailable otherwise. Regions are half-open and are not permission to access them. |
| `svd_file` | Path of the loaded SVD, on the **server** filesystem. |

`context_id` is derived from the content: it changes whenever any fact or the
memory map changes and is stable otherwise. When GDB cannot run the collector,
the configured facts are still returned and each GDB fact explains the failure.
The optional `timeout` is limited to 300 seconds.

### `svd.peripherals`

Returns the loaded SVD device and peripheral/register metadata as JSON. When no
description has been loaded, `loaded` is false and `peripherals` is empty.

```json
{"jsonrpc":"2.0","id":11,"method":"svd.peripherals"}
```

### `svd.correlation_snapshot`

Returns versioned register and field metadata for the SVD currently loaded in
GDB, without reading target memory. The response includes a SHA-256 digest of
the canonical device metadata. The metadata is limited to 4 MiB; a missing
SVD or an oversized snapshot is an explicit error. The optional `timeout` is
limited to 300 seconds. This endpoint does not itself enforce dashboard
approval or metadata prohibitions.

### `svd.inspect` and `svd.read_register`

`svd.inspect` returns bounded metadata for one loaded peripheral, including
register sizes, access attributes and optional fields. It performs no hardware
read. Supply an exact `peripheral`, a `registers` array of 1–16 names or
`null` for the first 16, and `include_fields` (boolean). The response contains
a fingerprint of the selected metadata and reports whether the register list
was truncated.

`svd.read_register` takes the same selection and field flag, plus the
`fingerprint`, one selected `register`, its exact integer `address` and byte
`length`. It verifies the current metadata and range in the same serialized
GDB command before reading. Unsupported, unaligned or explicitly write-only
registers are rejected. An absent access attribute is unknown, not a safety
guarantee. The result contains raw bytes and field values in both byte orders.
Errors are returned in an `error` field; a failed read may have had effects.
Like other server RPCs, these endpoints do not themselves implement the
dashboard's auditor approval or address-denial policy.

### `diagnostics.registers` and `diagnostics.decode_fault`

`diagnostics.registers` reads only the explicitly named CPU registers from the
selected GDB frame. Supply `names`, an array of 1–32 unique register names.
Each result identifies the register and either its integer `value` or an
`unavailable_reason`. This is target access; the endpoint does not implement
dashboard approval.

`diagnostics.decode_fault` decodes supplied observations without reading
target memory, registers or symbols. Supply `memory`, an array of at most 16
non-overlapping objects with integer `address` and lowercase hexadecimal
`bytes` (at most 4096 bytes total); `registers`, an object mapping names to
integer values; `architecture`, a string or `null`; and boolean
`include_stack` and `include_decoded_info`. Optionally, `cached_cpuid` is an
unsigned 32-bit integer requesting reuse of the matching CPUID from the
current context-bound architecture probe. It does not read the target; a
missing, stale or mismatched probe, or captured bytes conflicting with CPUID,
produces an error. When used, `reused_identification` records its value and
source separately from the captured observations. Missing inputs are reported in
`missing_memory` and `missing_registers`. The decoder interprets captured
words as little-endian; it does not detect the target byte order. Errors are
returned in an `error` field. Both methods accept an optional `timeout`.

### `analyze.address`

Correlates one address inside GDB and returns every view in a single result:
the nearest symbol (`info symbol`), the enclosing debug-information function,
the source file and line, the disassembled instruction, ELF context
(executable, object file and section) and the bytes actually observed on the
target. Supply `address`, an integer within the 64-bit address domain, and an
optional `timeout`. Each part is resolved independently and reports an
explicit `unavailable_reason` when it cannot be resolved; one missing source
of information never hides the others. The observed bytes are read directly
through the selected GDB remote connection, in ascending address order: 16
bytes, or fewer at the end of the 64-bit address space. Disassembly uses only
the captured bytes. With no target connected, GDB can instead disassemble its
file-backed memory view, labeled `gdb-file-memory`, without treating it as a
target observation. A missing remote connection, failed or incomplete read, or
unsupported GDB disassembler API is reported as unavailable. Symbol and source
metadata describe GDB's loaded symbol view, not evidence of what is running.
This is target access; the endpoint does not implement dashboard approval.
Invalid parameters are rejected by the RPC.

### `analyze.firmware_identity`

Verifies inside GDB that the firmware observed on the target matches the
loaded ELF executables, and returns an explicit `verdict`: `confirmed` (every
file-backed loadable region was fully read back and matches), `partial`
(everything compared matches but some content could not be verified),
`divergent` (observed bytes or symbol addresses contradict the artifacts) or
`unverifiable` (nothing could be compared), with explicit `verdict_reasons`.
The only parameter is an optional `timeout`; unexpected parameters are
rejected. For each loaded ELF the result reports the file's SHA-256
fingerprint and size, its GNU build id when present, machine and entry point,
and each file-backed `PT_LOAD` region compared at its load (flash) address:
`compared_bytes`, SHA-256 digests of the compared artifact and observed bytes,
`match`, the `first_divergence` address, and an explicit `unavailable_reason`
when verification was impossible. A bounded sample of globally unique function
symbols is also checked against GDB's resolved addresses (bit 0 is tolerated
as an interworking bit). Observed bytes are read directly through the selected
GDB remote connection, never from GDB's file-backed memory view, and at most
4 MiB is read in total; a missing remote connection makes every region
explicitly unverifiable. The SHA-256 of a local or transferred ELF proves file
integrity only — correlate the reported digests with the transferred artifact
digests — and a confirmed verdict covers only the regions compared during the
check. This is target access; the endpoint does not implement dashboard
approval.

### `toolkit.commands`

Lists the pyGdbToolkit commands loaded in GDB, each with its `name` and
`summary`. Every command registers its own help in the toolkit session.

```json
{"jsonrpc":"2.0","id":12,"method":"toolkit.commands"}
```

### `toolkit.help`

Returns the help of every toolkit command, or only of `command` when given
(unknown names return `-32602`). Each entry has `name`, `summary`, `usage`
(a list of `syntax`/`description`), and `notes`. The client `help` command
renders this result.

```json
{"jsonrpc":"2.0","id":13,"method":"toolkit.help","params":{"command":"svd"}}
```

### `logs.get`

Returns events after sequence `since`; `limit` is from 1 to 10,000.

```json
{"jsonrpc":"2.0","id":7,"method":"logs.get","params":{"since":0,"limit":1000}}
```

Each event has `sequence`, UTC `timestamp`, `source`, `stream`, and `message`.
All events are retained in `events.jsonl` under the configured log directory.
Console text emitted later by GDB, outside the original command response, is
also delivered with `source: "gdb"` and `stream: "console"`.

### `logs.subscribe`

Subscribes this connection to subsequent log events.

```json
{"jsonrpc":"2.0","id":8,"method":"logs.subscribe"}
```

The server then emits notifications:

```json
{"jsonrpc":"2.0","method":"log.event","params":{"sequence":42,"timestamp":"2026-09-30T12:00:00+00:00","source":"gdb","stream":"mi","message":"(gdb)"}}
```

### `server.shutdown`

Requests orderly shutdown of WebSocket, GDB, and the OCD.

```json
{"jsonrpc":"2.0","id":9,"method":"server.shutdown"}
```

