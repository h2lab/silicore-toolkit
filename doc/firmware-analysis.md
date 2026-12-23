<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# Firmware acquisition and analysis

This chapter records the milestone 1 architecture and the versioned contracts
for firmware acquisition, import and optional static analysis. It deliberately
reuses the existing memory-map, target-memory, file-transfer and ELF facilities.

## Existing extension points

- `pyGdbToolkit.memmap` combines GDB-server memory-map declarations, allocated
  ELF sections, SVD register envelopes and architecture-owned runtime evidence.
  These sources retain their provenance: ELF sections and architecture windows
  are not physical-memory declarations, and SVD envelopes are not dumpable
  regions. A GDB-server `flash` declaration is a candidate, not proof that the
  whole range exists or is readable. The existing `memmap discover --verify`
  samples declared endpoints; it does not prove continuity.
- `pyGdbToolkit.target_memory.TargetMemoryReader` performs exact reads and
  reports access failures as `TargetReadError`. It is the target-access
  boundary to reuse for bounded dump blocks.
- `pyGdbServer` already exposes JSON-RPC 2.0 over WebSocket and workspace file
  transfer. Workspace downloads are chunked; uploads are single-request and
  limited to 5 MiB. RTOS project staging has a separate manifest-constrained,
  chunked protocol and must not be repurposed as an unrestricted firmware API.
- The dashboard's `project` command transfers declared RTOS build artifacts.
  `ElfInspector` analyzes those local ELF artifacts with `pyelftools`; it is
  not a general firmware importer. Capstone also disassembles explicitly
  supplied Thumb bytes. The angr and Ghidra providers are separate
  dashboard-side analysis backends described below.
- Dashboard skills and pyGdbKnowledge are optional LLM-facing facilities.
  Neither is required to acquire or import an image, or to run static analysis.

## Responsibilities

1. **`pyGdbToolkit`** qualifies dump candidates using existing memory-map
   evidence and performs bounded, exact reads only within accepted ranges. It
   does not scan address space, read SVD/MMIO regions, infer physical capacity,
   or turn failed reads into data.
2. **`pyGdbServer`** exposes the target-side operations through bounded,
   versioned JSON-RPC methods. It transports data and explicit read outcomes;
   it does not depend on Ghidra, LLMs or RAG.
3. **`silicore-dashboard`** owns the local firmware workspace, imports local
   ELF/BIN artifacts, persists manifests and acquired data, and orchestrates
   analysis providers.
4. **angr and Ghidra** are dashboard-side providers. angr is the default and is
   loaded only when analysis is requested; Ghidra is explicitly enabled and
   validated at startup. Their output is normalized into a Silicore-owned JSON
   contract; neither is required by the server or toolkit.

## Firmware image manifest, schema version 1

Every imported or acquired image has a UTF-8 JSON manifest with
`schema_version: 1`. Addresses and sizes are non-negative JSON integers;
address ranges are half-open. SHA-256 values are lowercase hexadecimal.
Paths are relative to the manifest and must remain inside the firmware
workspace. `image_id` is an opaque identifier generated once when the
manifest is created.

```json
{
  "schema_version": 1,
  "image_id": "b51e8f20-0c8b-4ba7-8ef6-241e098e6166",
  "created_at": "UTC timestamp",
  "origin": {"kind": "import", "source": "local path"},
  "target": {"architecture": null, "vendor": null, "soc": null},
  "entrypoint": 134217729,
  "artifacts": [
    {"path": "artifacts/firmware.elf", "format": "elf", "size": 1234, "sha256": "..."}
  ],
  "regions": [
    {
      "start": 134217728,
      "end": 134221824,
      "kind": "flash",
      "source": "gdb-server",
      "qualification": {"status": "verified", "evidence": []},
      "status": "partial",
      "segments": [
        {
          "start": 134217728,
          "size": 1024,
          "path": "segments/0.bin",
          "file_offset": 0,
          "sha256": "..."
        }
      ],
      "unreadable": [
        {"start": 134218752, "size": 256, "error": "target read failed"}
      ]
    }
  ]
}
```

For imports, `artifacts` records the original file and its digest. The initial
importer supports ELF and raw BIN. ELF metadata is read using LIEF; `PT_LOAD` entries describe file-backed
bytes at `p_vaddr`; zero-fill bytes (`p_memsz - p_filesz`) are not synthesized.
The ELF entry point, architecture, virtual and physical segment addresses are
retained as metadata. These fields do not claim the same contents are present
on a connected target. A raw BIN requires an explicit load address before it
can be placed in the address map.

For target dumps, `segments` contains only bytes successfully read. An
unreadable block is represented by its address, size and error in `unreadable`;
it is never filled with zeroes or other substitute bytes. Segment files are
hashed independently, and their address ranges must not overlap. Imports and
dumps are each limited to 512 MiB per artifact/region. Image directories are
created atomically under `--firmware-workspace` (default
`~/.silicore-toolkit/firmware`) and retained with their manifests.

The existing `MemoryRegion` is the canonical declared-range type; the
manifest adds acquisition outcome and artifact references rather than
redefining memory-map semantics. In particular, `qualification.status` is
evidence about dump eligibility, not a claim that every address in the range
is readable.

## Static-analysis result, schema version 1

Provider output is JSON with `schema_version: 1`, a provider identifier, the
input image identity/digest and normalized program metadata. Each function
contains its start/end address, name, instructions, memory references, calls
and basic blocks with successor addresses. Instruction records preserve
address, bytes, mnemonic and operands; references preserve source instruction,
target address and reference kind. Decompilation is not part of the initial
export and may be requested separately. Consumers must reject unsupported
schema versions instead of guessing at fields. An optional `limitations` array
contains up to 32 non-empty strings of at most 1,024 characters each; consumers
must preserve and display it. Existing results without this field remain valid.
Older strict consumers that do not recognize this field must be updated before
they can load results that include it.

For version 1, every provider must set `input.sha256` as follows:

- ELF: the SHA-256 of the entire ELF artifact.
- BIN or target dump: SHA-256 of the bytes
  `silicore-firmware-segments-v1\0`, followed by each readable segment in
  ascending start-address order. Each segment contributes its start address
  and size as unsigned 64-bit big-endian integers, followed by the 32 raw
  bytes of its content SHA-256. Segments must not overlap.

The dashboard revalidates the current manifest and artifact/segment bytes and
compares this digest and image ID before publishing a provider result or using
a saved result for correlation, suggestions or agent hardware evidence. For
binary inputs, `program.image_base` must also equal the first segment's load
address. Results with a different digest convention or an incorrect binary
base are rejected and must be regenerated with a conforming provider. A
mismatch prevents publication or evidence disclosure; an
in-progress analysis may nevertheless already have changed its native
provider project. These checks are not signatures and cannot prove that a
provider actually analyzed the declared input or that the image matches a
live target. They validate the image at the time it is read, not against
subsequent external modifications.

The export describes static analysis of the selected image only. It must not
be presented as evidence of live target contents or actual hardware accesses.

## Provider-independent analysis engine

The `silicore_analysis` package imports the version-1 provider result into
immutable models without importing Ghidra, the dashboard or an LLM. Its SVD
correlator consumes the existing `SvdDevice.to_dict()` representation and
builds per-function profiles from provider-resolved memory references. Its
local CMSIS-SVD loader produces the same register metadata shape without
depending on target-side toolkit modules.

The normalized in-memory model defines `InputSource`, `SensitiveOperation`
and `DataFlowPath` records. `discover_static_inputs_and_operations` classifies
exact, resolved API basenames from a bounded catalog and retains Ghidra memory
references as static memory-operation candidates. This includes common network,
UART, USB, file, IPC and driver APIs, selected copy/allocation/persistent-write
calls, and Camelot-style syscall names. For example, `copy_from_kernel` is
classified as a Camelot `kernel_exchange` input: it reads the task's dedicated,
statically-defined SVC exchange area. That area can carry IPC payloads as well
as other syscall/event data, so the API name alone does not establish the
payload's origin. It is not treated as an arbitrary pointer copy, and its
payload is not assumed to be attacker-controlled. Discovery records the API
call site; it does not itself recover the exchange area's address or size.
The agent can request the `camelot_exchange` view of
`firmware_hardware_evidence` for an analyzed ELF. It checks that the allocated,
writable `.svcexchange` section agrees with both `_s_svcexchange` and
`_e_svcexchange`, and reports their half-open bounds and the exact ELF and
analysis digests. Missing, ambiguous or inconsistent evidence is an error.
This view works without an SVD; it neither proves the OS identity nor checks
`CONFIG_SVC_EXCHANGE_AREA_LEN`, `layout.json`, final placement or target state.
In particular, intermediate and final application ELFs may have different
addresses; select and associate the desired artifact explicitly.
For a named Camelot project with an application link and saved analysis,
`project firmware-exchange LINK_ID LAYOUT_TASK` and the agent's approved
`project_camelot_exchange` tool additionally compare the ELF bounds with the
selected layout RAM region and the transferred kernel configuration. The task
name is selected explicitly and is not proven to identify the linked component.
Each file is revalidated against its transfer digest; neither matching values nor
matching digests prove a common build or live target identity.
Camelot-specific call rules live in `silicore_analysis.camelot`; additional
OS classifiers can be registered in `silicore_analysis.flow`. Classifiers
currently run without selecting or identifying an OS, so a matching name is
only a candidate and does not establish that the image actually uses Camelot.
Ambiguous names such as `read`, unresolved indirect
calls, uncatalogued APIs, application entry points and callbacks are not
guessed. These candidates do not imply execution or vulnerability.
`discover_call_paths` and the agent's approved `call_paths` evidence view
associate input and operation candidates in the same function or along
provider-resolved calls to exact exported function entries. Results retain
source and sink addresses, function and call-site sequences, analysis digests,
and bounded scan counts, unmapped-target samples, cycle counts and truncation
reasons. The scan limits functions, calls, points, states, paths and call
depth; missing targets, unresolved indirect calls, skipped cycles and returns
to callers mean coverage is incomplete. When scanning stops before building
the graph, unknown counts are reported as null. Unmapped counts are unique
exported call references with no exported target function, including normal
external APIs. `call_paths` needs no SVD and rejects `include_indirect`.
These candidates establish neither execution order, feasibility, attacker
control nor data dependency. `data_flow_paths` remains empty until data
dependencies are actually traced; call connectivity is not taint evidence.

Each match retains the source instruction, referenced address, operation
when the provider identifies one, peripheral/register names, candidate SVD
fields, mapping confidence and evidence. Exact register-base matches are
distinguished from in-register offsets and overlapping SVD declarations.
Per-function profiles also group matched activity by peripheral, preserving
the referenced registers and counts of read, write, read/write and unknown
operations.
Unmatched references are preserved with a reason instead of being discarded.
Field candidates describe the matched register; they do not claim that a
specific field was read or written. References are static provider evidence,
not proof that an access executes on a live target. Indirect addresses are
correlated when the provider supplies their resolved target; the engine does
not perform architecture-specific data-flow reconstruction. Validated
reconstructed references can also be supplied separately, retaining their
call context and snapshot provenance in matched and unmatched profiles.

## Dashboard acquisition and import

The local dashboard commands are:

```text
firmware list
firmware select IMAGE_ID
firmware import FILE [--address ADDRESS]
firmware read FIRMWARE_BIN [--address ADDRESS]
firmware architecture IMAGE_ID [--select ARCH --entry ADDRESS]
firmware candidates
firmware dump REGION_INDEX
firmware analyze IMAGE_ID
firmware resolve-indirect IMAGE_ID
firmware functions IMAGE_ID [FILTER]
firmware decompile IMAGE_ID ADDRESS
firmware correlate IMAGE_ID RESULT_FILE SVD_FILE [--include-indirect]
firmware suggest IMAGE_ID RESULT_FILE SVD_FILE FUNCTION_ADDRESS [--include-indirect]
```

`firmware list`, `firmware import`, and `firmware read` work without a target
connection. `firmware read` imports a local BIN into the same workspace as
`firmware import`. A load address is required: specify `--address`, or omit it
when the selected file is a complete segment in a validated Silicore target-dump
manifest. The latter uses the address recorded for that segment and records its
provenance; it does not prove that the binary executes at that address. An
explicit address overrides the recorded address, for example when analyzing an
alias. Arbitrary BIN bytes do not reliably determine a unique load address.
ELF imports use `PT_LOAD` metadata. Other formats are rejected explicitly until
an importer is added. `--firmware-workspace DIR` selects the persistent local
image directory.

`firmware list` assigns and displays a persistent numeric index alongside each
UUID. Any dashboard command accepting `IMAGE_ID`, including project and audit
commands, accepts either value. Indexes are local to the firmware workspace and
are not reused when an image is removed. Preserve `firmware-index.sqlite3` when
moving or backing up the workspace; without it, indexes must be assigned again
and may differ. The UUID remains the identity stored in manifests and evidence.
The list also shows creation time, lowest declared region address, and recorded
source and target identity when available. `firmware select IMAGE_ID` selects an
existing image for subsequent firmware analysis commands: their `IMAGE_ID` can
then be omitted, while an explicit ID overrides the selection for that command.
Selection lasts for the dashboard session and is cleared when switching project
workspaces. For a `check-path` with multiple waypoint addresses and no explicit
image, use a `0x`-prefixed start address to distinguish it from an image index.

Target acquisition requires a stopped GDB target and is deliberately
operator-authorized. `firmware candidates` reads the server-declared memory map,
then samples the first and last byte of each `flash` range. A candidate is
eligible only when both samples are readable and it does not overlap another
declared range or a loaded SVD register envelope. This evidence does not prove
the whole region is present or readable. `firmware dump REGION_INDEX` reads
only the selected candidate, in 1 MiB blocks, with a 512 MiB region limit.
Each block is checked against the candidate snapshot and current GDB context.
Read errors are recorded and the remaining blocks are attempted; a transport
or context failure aborts publication of the image.
The image also retains GDB's effective byte order and any instruction-set
variant from a context-bound, previously cached architecture probe. These are
session observations, not proof of the target's actual configuration; no
additional target probe is performed to obtain them. The byte-order snapshot is
checked again before each block read. If unavailable, its reason is recorded.

The dashboard agent can also request acquisition without a project. Its
`firmware_dump_candidates` tool requires approval before sampling endpoints.
After reviewing the returned candidates, the agent can propose
`firmware_dump_region` using the exact token, index, address and length.
The auditor must separately approve that range; the gateway verifies it
against the qualified snapshot and the live target context before reading.
Configured memory prohibitions remain effective: discovery is denied when
endpoint addresses cannot be checked against a prohibition, and a dump is
denied if its range overlaps one. The workspace stores the bytes locally;
only the image ID, status, segment count and unreadable-block details are sent
to the model.
Timeout or cancellation does not publish an incomplete image, although an
in-flight target read may still complete.

## Angr firmware analysis

Angr and Capstone are included in the standard installation. Angr is the
default analysis provider and uses Capstone to decode instructions. Angr
includes native dependencies but does not require Java or Ghidra. Use
`--enable-ghidra` to select Ghidra instead.

If angr reports incompatible Protobuf generated-code and runtime versions,
reinstall the toolkit and its dependencies in the dashboard's Python
environment, then restart the dashboard. Use an isolated environment if other
packages require an incompatible Protobuf version.

Import an ELF or BIN, then run `firmware analyze IMAGE_ID`.
The result is saved as `analysis/angr-v1.json`; it can be reviewed and linked
to a project in the same way as other saved results. The agent's
`firmware_analyze` tool uses the selected provider and requires approval.
Angr supports a single ELF or one complete binary segment, including a
single-segment target dump. Multiple or partial segments are not combined or
filled. The exact image identity is verified before and after analysis. The
provider stages a digest-verified copy and normalizes Thumb addresses by
removing the mode bit.

For BIN input, `firmware architecture IMAGE_ID` shows bounded Capstone
disassembly candidates for little-endian Cortex-M, ARM, AArch64 and RISC-V 64.
The default provider automatically selects Cortex-M only when the vector table
is plausible, at least 75% of the sampled bytes decode as Thumb instructions,
and the other candidates score at least 25 percentage points lower. These are
heuristics, not proof; a different architecture, processor variant, byte order
or load address may be correct. Other cases require an explicit choice:

```text
firmware architecture IMAGE_ID --select cortex-m --entry 0x08000009
firmware cfg IMAGE_ID
```

Selections may also use `arm`, `aarch64`, or `riscv64`; the entry must be inside
the image, and Cortex-M entries must retain the Thumb bit. The selection is
stored in `analysis/raw-model-v1.json` and bound to the image digest and base.
Results retain the chosen model and the unverified confidence as limitations.
Xtensa and RISC-V 32 are not supported by this angr backend. Ghidra can use the
same inferred or selected model, but its generic language may not match the
actual processor variant; use `--ghidra-language` when the exact language is
known. Ghidra requires a compatible installed language for any other processor.

This first backend exports angr CFGFast functions, decoded instructions,
resolved call sites and basic blocks. Discovery is incomplete: indirect jumps,
untranslated instructions, calls and functions can be missing. Empty or
partially decoded blocks and unresolved known call sites are counted. The
export rejects results exceeding 5,000 functions or 200,000 instructions; these
limits do not bound the time or memory used by CFGFast itself. It **does not**
export memory references or perform data-flow tracking, SSA, value coverage,
indirect reconstruction or decompilation. Empty memory-reference lists are not
evidence of absent memory accesses. `firmware functions`, `firmware decompile`
and `firmware resolve-indirect` are not available with this provider; use the
saved analysis in the reverse review instead.

The versioned result carries explicit `limitations`, propagated to evidence
views, audit records and agent summaries. Absence of a function, call, path or
reference does not establish its absence from the firmware or live target.
To test the provider, run `tox -e angr`.

### Triton dynamic trace

The dashboard installs the dynamic-analysis engine by default with
`pip install 'silicore-toolkit[dashboard]'`. The `triton-library` package is the
Triton binary-analysis library, not the unrelated GPU compiler package named
`triton`. The current release is a prerelease; platform and Python wheels are
limited, so an unavailable distribution must be installed from the Triton
project's sources.

`firmware analyze IMAGE_ID --dynamic` starts a bounded Cortex-M Thumb
emulation and taint trace, independently of the selected static provider. It
does not run instructions on the target. For an offline trace, supply the
complete explicit register state as repeated `--register NAME=VALUE`
arguments: `r0` through `r12`, `sp`, `lr`, `pc`, and `xpsr`. Supply concrete
data bytes with repeated `--memory 0xADDRESS:HEXBYTES`, and optionally select
`--max-steps N` (1 to 1024, default 256). For example, an offline trace with a
four-byte input at `0x20000000` can use `--memory 0x20000000:01020304`;
the required register values must come from the scenario being modeled.

Alternatively, on a connected and stopped Cortex-M target:

```text
firmware analyze IMAGE_ID --dynamic --target --memory 0x20000000:100 --max-steps 256
```

In target mode each memory argument is `0xADDRESS:HEXLENGTH`, so `100`
requests 256 bytes. Only the explicitly listed ranges are read, at most
4096 bytes in total. The command captures the CPU registers and rechecks the
selected context, target status and register values; this is not an atomic
snapshot and cannot exclude changes such as DMA. No peripheral is read
implicitly. Even explicitly requested MMIO reads may clear status bits or
consume FIFO data. Inspect and approve each range before use. The loaded
firmware is not automatically verified against target memory.

All explicitly supplied or captured data bytes are taint sources; firmware
bytes and initial CPU registers are not. SVD register matches and saved
memory-map discovery are historical context, not permission to read the
device. Unknown values, unsupported instructions and execution bounds limit
the trace; consult its recorded stop reason and limitations. Absence of a
taint or access is not proof of absence on hardware.

Results, including the initial concrete state, are saved as private
content-addressed `analysis/triton-dynamic-*.json` files in the selected
firmware workspace. A named project uses its own firmware workspace and records
manual operation summaries in its journal. Treat these files as sensitive.
With a project selected, successful `memmap discover` and `memmap probe`
operations also save a historical discovery snapshot for later traces.
The `firmware_dynamic` LLM tool runs the same trace and requires auditor
approval; target-mode reads remain subject to local register and memory
restrictions. The tool returns a summary rather than the captured state.
Its summary includes instruction and tainted-instruction counts; detailed
traces and captured values remain in the local result file.
Test the integration with `tox -e triton`.

### Reverse with SVD correlation

`firmware reverse IMAGE_ID` works offline without a board or pyGdbServer. It
reuses a valid saved analysis or generates one. If an SVD is available through
offline `svd read FILE` or on the connected server, it correlates memory
references with that SVD. Without an available SVD, the call tree remains
available but MMIO correlations and hardware-derived name proposals are
explicitly unavailable, not zero. Load an SVD and repeat the reverse to add
them. Ghidra also reconstructs indirect references when supported. Angr independently
scans up to 5,000 recovered blocks for concrete memory addresses, with a
maximum of 4,096 bytes per block and 50,000 references. It assumes unknown
initial registers and memory and an empty Thumb IT state; it does not follow
state between blocks. A simulation or Claripy error makes the affected block
incomplete; scanning continues with the remaining blocks. Failure counts and
types, limits and assumptions are reported, so the resulting MMIO evidence
must be treated as partial. Blocks outside their declared function range are
skipped rather than attributing their references to the wrong function.
The additional references are recomputed for the review, not added to the
saved analysis.

The call tree, register matches and proposed names are static candidates,
not proof that an instruction executed or that the SVD matches the device.
The operator must review proposals. A vector-table entry is an unverified
candidate unless an explicit model was selected; an ELF entry comes from its
manifest. A changed local SVD must be loaded again before reverse.

### CFG and bounded symbolic paths

These commands use angr and one ELF or supported raw segment. The path commands
require an angr-compatible configured provider; `cfg` uses angr even when Ghidra
is configured for reverse. They do not require a target connection:

```text
firmware cfg IMAGE_ID
firmware paths IMAGE_ID START TARGET [--register NAME=VALUE] [--max-steps N]
firmware check-path IMAGE_ID START ADDRESS... [--register NAME=VALUE] [--max-steps N]
firmware reachability IMAGE_ID START TARGET [--register NAME=VALUE] [--max-steps N]
```

`cfg` runs angr CFGFast, including when Ghidra is the configured reverse provider.
Its content-addressed results are kept separately from the original reverse
analysis and merged into the displayed call tree immediately and on later
reverse loads. Functions are matched by exact entry address; distinct call
sites and previously discovered functions are retained. New CFG-only edges
are marked `[CFG]`, and the contributing result digests and limitations remain
visible. Existing names, approvals and SVD/MMIO evidence are preserved; CFG-only
functions are not automatically subjected to another MMIO scan or naming.
All edges remain static candidates, not proof of execution. `paths` searches
for up to four paths, while `reachability`
stops at the first one. `check-path` checks the exact instruction-address
sequence returned by a previous search; include `START` as its first address.
Addresses use `0x` hexadecimal notation. ARM Thumb instruction addresses
retain their mode bit. Repeat `--register` for concrete register assumptions,
for example `--register r0=0 --register r1=0x1000`.

The initial state is an angr blank state with architecture defaults and loaded
firmware-backed memory; uninitialized registers and memory are symbolic. Each result records these
assumptions, the image digest, instruction addresses, solver constraints and
satisfiability, and any truncation. Search is limited to 16 active states and
1–256 instruction steps per path (64 by default). `found` establishes only
feasibility under this model; `initial_unsatisfiable` identifies contradictory
initial register constraints; `unknown` is not proof of unreachability or
infeasibility. Indirect control flow, simulated external calls, unsupported
instructions, modeling choices and limits can leave paths unexplored. This
does not establish that the analyzed image is running on the target.

The LLM tools `firmware_cfg`, `firmware_paths`, `firmware_check_path`, and
`firmware_reachability` expose the same operations with auditor approval
before firmware-derived evidence is disclosed. A timed-out or cancelled
analysis can continue in the background. Results are recorded in an active
audit journal, but symbolic exploration results are not saved as reusable
analysis files.

## Optional Ghidra analysis and reverse engineering

Ghidra is controlled locally through the PyGhidra Python API in headless mode;
the dashboard does not launch Ghidra's graphical interface. The feature is
opt-in, and neither the dashboard's normal operation nor `pyGdbServer`
requires Ghidra. Install the optional Python dependency with
`pip install silicore-toolkit[ghidra]`, then enable it with
`--enable-ghidra` and provide `--ghidra-home DIR` or the `GHIDRA_HOME`
environment variable. PyGhidra 3.2 requires Ghidra 12.0 or newer. Ghidra
requires a compatible JDK; for example, the supplied Ghidra 12.2 distribution
declares Java 25 as its minimum. `JAVA_HOME_OVERRIDE` can select that JDK.
For raw target dumps, the provider selects a Ghidra language from the recorded
GDB architecture, byte order and, when available, the context-bound
architecture-probe variant. Automatic selection currently supports
little-endian Cortex-M, AArch64, and explicitly sized RISC-V GDB architectures.
For Cortex-M it selects a Thumb-default language. The dashboard normally runs
`lscpu` on connection, which can populate the probe variant even when GDB
reports only `arm`. Automatic selection rejects conflicting or insufficient
metadata rather than guessing. Older dumps and imported BINs may lack these
facts; big-endian and other ambiguous cases also require an explicit language.
Use `--ghidra-language LANGUAGE_ID` or set `target.ghidra_language_id` in the
image manifest; the command-line option takes precedence. If an existing
Ghidra project uses a different language, use that existing language or
acquire/import another image instead of silently reusing the wrong project.
ELF imports use Ghidra's ELF loader to determine the language and image base.

`firmware analyze IMAGE_ID` analyzes the selected local image without a
connected target. Its versioned Silicore result is written to
`analysis/ghidra-v1.json`; the corresponding native Ghidra project is retained
under `analysis/ghidra/` so subsequent reverse-engineering commands can reuse
the analysis. Fragmented dumps are loaded as separate memory blocks, preserving
unreadable gaps rather than filling them. Analysis has a 15-minute timeout.
For a little-endian Cortex-M target dump whose readable Flash begins at the
declared region start, a plausible vector table supplies the reset-handler
entry point before analysis. The initial stack pointer must be aligned, and
the Thumb reset address must lie within a captured segment. This is a static
candidate, not proof that the table is active; a partial dump, relocated table,
bootloader or unsupported metadata may prevent discovery. Reanalyzing an
existing project adds a missing reset entry and runs Ghidra analysis again.
Ghidra rejects project paths containing hidden directory components. For such
workspaces the dashboard uses a temporary local symlink to open the project,
which remains stored in the workspace; the temporary directory must itself
have a Ghidra-compatible path and the host must permit directory symlinks.
Existing projects whose first binary segment was loaded at the wrong address
are rejected: back up and remove that native project before reanalyzing, or
import the firmware as a new image. A previously exported result with an
incorrect binary base is also rejected. For BIN images and dumps, analysis,
function listing and decompilation compare each image segment with its
corresponding Ghidra memory block. A project with different bytes is rejected,
even if its load addresses are correct; back up and remove the native project
or import the image again. This does not check additional Ghidra memory blocks
or analysis metadata, does not yet apply to ELF projects and does not
establish that the image matches a live target.

An optional local integration check exercises the real Ghidra loader, project
reopening and worker-thread shutdown without a target, source code or ELF.
Install the `ghidra` extra in the test environment and set a compatible JDK,
then run:

```console
SILICORE_TEST_GHIDRA_HOME=/path/to/ghidra \
JAVA_HOME_OVERRIDE=/path/to/jdk \
python -m pytest -q tests_client/test_analysis.py -k real_ghidra
```

Use `firmware functions IMAGE_ID [FILTER]` to browse analyzed functions from
the dashboard; results are capped at 100 and can be narrowed by a case-
insensitive name filter. Use `firmware decompile IMAGE_ID ADDRESS` to display
Ghidra's decompilation for a function entry address. These commands do not
open a separate Ghidra window. The static export contains functions,
instructions, references, calls and control-flow blocks; it does not claim to
describe live hardware state.

With Ghidra enabled, the dashboard agent can use `firmware_list` to select a
local image, `firmware_analyze` to analyze it, and `firmware_functions` and
`firmware_decompile` to inspect the result. Analysis requires approval because
it changes the local Ghidra project and writes the result. Function listing and
decompilation each require approval before firmware-derived information is
disclosed to the model provider. Analysis returns only a summary; no firmware
bytes are sent to the model. The same language inference and error handling
apply as for the manual command.

The agent analysis timeout defaults to 1,000 seconds and can be set up to
1,800 seconds. Ghidra's analysis monitor itself has a 15-minute limit.
Cancelling or timing out the agent operation cannot stop a running worker:
it may continue modifying the native Ghidra project. A timeout before analysis
completes does not publish the JSON result. Check the workspace before retrying;
cancellation during result persistence can still complete that write.

With Ghidra enabled, `firmware_resolve_indirect` performs a separate, approved
P-code scan of an already analyzed BIN image or target dump. It persists
`analysis/ghidra-indirect-v1.json` without changing the existing v1 result
contract. The sidecar is bound to the firmware digest and the exact saved
analysis result; if either changes, rerun the analysis and scan. Other
providers may implement the same optional operation. ELF inputs are not yet
supported by this scan.
The equivalent manual command is `firmware resolve-indirect IMAGE_ID`; it
requires an enabled provider supporting indirect reconstruction, but not an
agent or target connection.

The scanner resolves a limited set of P-code constant operations, snapshot
loads and direct-call arguments and return values. It examines local accesses
and one caller-to-callee context; unresolved parameters, ambiguous merges,
indirect calls and unsupported operations are not guessed. Reads used in
reconstruction come only from verified image segments, never the live target.
The Ghidra project must not contain initialized memory blocks outside those
segments; its segment bytes and initialized blocks are checked again after
the scan. Each candidate records the access instruction, operation, caller,
known argument slots, snapshot reads and resolved return calls. Snapshot
values can differ from runtime memory, and Ghidra's analysis metadata and
control-flow recovery are not independently proven.

The scan is bounded to 4,096 function lookups, 50,000 P-code operations per
function, 2 million operation/evaluation steps, 32 expression levels, 10,000 candidates and
10 minutes, with a 15-second per-function decompiler timeout. The result
reports scanned functions, unresolved expressions, discarded out-of-body
operations, decompilation failures and any truncation reason. A time-out or
cancellation cannot stop an already running worker. These bounds and failures
mean that an absent peripheral is not evidence that the firmware does not
use it.

The agent's `firmware_hardware_evidence` tool can inspect a saved provider
result even when Ghidra is disabled. The `peripherals`, `matches` and
`unmatched` views correlate it with the SVD currently loaded in the GDB
session, without reading target memory. The SVD is retrieved from the server,
not from a dashboard-local interpretation of its filesystem path. If no SVD is
loaded, these views report an error; `references` remains available to inspect
raw provider-resolved addresses, which can be investigated with skills and
retrieved documentation. Each evidence request requires approval for disclosure
to the model provider.

Results are paginated: pass `next_offset` and `snapshot` to continue the same
view. A changed analysis result or SVD invalidates the snapshot. Pages preserve
register matches, operation, instruction addresses, confidence, evidence and
candidate fields, as well as unmatched references in their own view. These are
static observations, not proof of execution or field-level access; the loaded
SVD must be checked against the analyzed device. The result includes the
verified input digest and a digest of the saved analysis result. An image
change that alters the analysis input invalidates saved evidence, including
subsequent pages.

After an indirect scan, use `indirect_matches` to correlate reconstructed
candidates with the loaded SVD. `indirect_references` and
`indirect_failures` do not require an SVD. These views use the same approval,
pagination and snapshot-token rules as other evidence; changing the sidecar,
base analysis or SVD invalidates the relevant token. Mapping confidence
describes the address-to-register mapping, not confidence that an access
occurs at runtime. A single instruction may produce multiple records for
different call contexts or overlapping SVD register declarations.

For an integrated per-function profile, set `include_indirect` to `true` on
the standard `peripherals`, `matches`, `unmatched` or `references` view.
The indirect result must already exist and match the exact firmware and saved
analysis; missing, invalid or stale results are errors, not silently omitted.
The snapshot token also binds the indirect result. Matched and unmatched
reconstructed records retain their call and snapshot provenance, and scan
coverage and failure counts are included in each page. The approval explicitly
warns that snapshot values and inferred arguments may be disclosed. Direct and
reconstructed observations, multiple call contexts and overlapping SVD
registers can describe the same instruction; counts are not execution counts.

Use `firmware correlate IMAGE_ID RESULT_FILE SVD_FILE` to correlate a saved
provider result with a local CMSIS-SVD file. `RESULT_FILE` is relative to the
image's `analysis/` directory (for example, `ghidra-v1.json`); the SVD path may
be absolute or relative to the dashboard's current directory. Correlation is
provider-independent and does not require Ghidra to be enabled. It only uses
memory-reference targets already present in the provider result; unmatched
references remain reported, and a match is static evidence rather than proof
of a runtime hardware access.

Add `--include-indirect` to `firmware correlate` or `firmware suggest` to
include a previously saved indirect scan in the per-function profile. This
also works without Ghidra enabled. The scan must be valid and bound to the
exact selected result; errors are reported rather than silently reverting to
direct-only evidence. The command displays scan coverage and provenance, and
suggestions disclose reconstructed snapshot values and call arguments to the
configured model. The flag is opt-in; existing commands remain direct-only.

Use `firmware suggest IMAGE_ID RESULT_FILE SVD_FILE FUNCTION_ADDRESS` to request
an LLM-assisted role and name suggestion for one analyzed function entry
address. It requires `--llm`, `--llm-skills`, `--knowledge-url`, and a dashboard
connection to pyGdbServer for the existing agent context; the command itself
does not read target memory. The selected function's disassembly operands,
references, calls, basic blocks, statically known callers, and SVD-correlated
evidence are sent to the configured LLM, together with the analysis input
digest. Calls and control-flow edges are provider observations and may be
incomplete; their listing order does not prove a runtime execution sequence.
When the complete evidence exceeds the agent prompt limit, the command reports
an error rather than sending a silently truncated profile.
The agent is asked to inspect applicable skills and retrieve relevant RAG
documentation, then distinguish static facts, interpretations, and hypotheses
with confidence and citations. Device-family knowledge is not hard-coded in
the correlation engine. Local hardware-rule assessments from enabled skills
are included as separate evidence in the prompt; a rule match is not a runtime
observation. Suggestions are display-only: this command does not rename
functions or modify Ghidra.

For an agent-led investigation, the native `firmware_record_conclusion` tool
can also append a model interpretation for an exact function entry or SVD
peripheral to the dashboard journal. It requires the saved analysis digest
from `firmware_hardware_evidence` and, for SVD-dependent interpretations, its
SVD digest. The dashboard checks identities and displays the interpretations
and their history in **Symbols** and **Devices and registers**. These are unapproved
hypotheses, not changes to Ghidra or auditor-approved names. Free-text agent
replies are not attributed retroactively; a model that does not call the tool
does not populate the views. See [the dashboard workflow](server-dashboard.md#inspect-firmware-and-name-functions)
for persistence and review instructions.

## Hardware profiler and recognition skills

`silicore_analysis.profile_hardware_functions` consumes a provider-neutral
analysis, its SVD-correlation profile and a `HardwareRuleSet`. It returns an
ordered per-function access profile, related function names from observed
call references, evidence-backed name proposals, confidence, and an explicit
`recognized`, `suggestion` or `not_identified` status. The engine does not
load manufacturer data itself; `SkillBrowser.available_hardware_rules`
discovers bounded `hardware-rules.json` files alongside validated skill
manifests and supplies their generic rule contracts to the engine.

The initial `stm32` skill applies only when the SVD device name matches
`STM32*`. Its declarative rules cover RCC enable-register writes, GPIO
configuration, UART/USART, SPI and I2C initialization, and common DMA setup
registers. New device families can add a skill and rule file without adding
vendor branches to the analysis engine. `firmware suggest` includes matching
rule results in the evidence sent to the configured agent; the existing skill
tools and pyGdbKnowledge retrieval remain responsible for manufacturer
documentation and cited, device-specific interpretation.

Rule results use observed operation order and register names, candidate SVD
fields, related calls, and any snapshot reads used to reconstruct an address.
Those snapshot values describe address-reconstruction provenance, not values
written to or read from an MMIO register. The version-1 static-analysis
contract does not carry direct MMIO data values. Static order and pattern
matches remain hypotheses, not proof of execution.

`apply_name_proposals` provides an explicit engine-level apply operation that
returns a new immutable analysis and `NameAnnotation` records retaining the
original names. `restore_name_proposals` restores those names only if the
analysis identity and currently applied names still match, preventing a
rollback from overwriting unrelated edits. These operations do not persist
annotations or write to Ghidra. The dashboard's central reverse review tabs
provide a separate, explicitly approved local annotation file and export.
They can also show image-linked agent conversation history and store an
auditor-entered name and note per function in the agent journal. That journal
is persistent only when `--llm-store` is configured; the SQLite schema is
migrated when an existing supported journal is opened. Session-level agent text
is not automatically interpreted as a function-specific proposal. These local
names are separate from the rule-annotation export. See
[dashboard reverse workflows](server-dashboard.md#firmware-reverse-engineering-in-the-dashboard).
It does not modify Ghidra or reinject annotations.
