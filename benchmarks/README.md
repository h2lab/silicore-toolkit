<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# Agent benchmarks

These tools turn the `--metrics` files of `silicore-dashboard` (see
[Performance metrics](../doc/llm.md#performance-metrics)) into tables and
statistics to compare agent configurations, for example before and after an
optimization. The report tool uses the standard library only; the harness
needs the dashboard with its `openai` extra. Neither is part of the installed
package.

## Report tool

```sh
python benchmarks/report.py metrics.jsonl [more.jsonl ...] --output DIR \
    [--baseline baseline/runs.csv] [--resamples 10000] [--seed 0]
```

The tool writes into `DIR`:

| File | Content |
| ---- | ------- |
| `runs.csv` | One row per benchmark run. |
| `rounds.csv` | One row per model request of a run. |
| `summary.md` | Count, median, quartiles and extremes of each metric per scenario and condition, warm/cold comparison and failed runs. |
| `comparison.csv` | With `--baseline`, the ratio of each median to the median of the same scenario and condition in the baseline `runs.csv`. |

It exits with status 1 and an error message when an input cannot be read,
is not a metrics file of schema 1, or contains no `bench.run` record.

### Run boundaries

The benchmark harness closes each scenario run with an instantaneous
`bench.run` record, written to the same metrics file:

| Attribute | Content |
| --------- | ------- |
| `scenario` | Scenario identifier. |
| `condition` | `cold` or `warm`. |
| `run` | Repetition number. |
| `success` | Whether the scenario oracle accepted the answer. |
| `discarded` | Optional; `true` for warm-up and priming runs, which the report leaves out. |

The records of a run are those of the same dashboard run (`run` field of the
records) since its previous `bench.run` record, so several files or interleaved
recorders can be aggregated together.

### Columns

`runs.csv`:

| Column | Source |
| ------ | ------ |
| `init_s` | Duration of the first `session.open`. |
| `audit_s` | Duration of the first `audit.refresh`. |
| `first_ttft_s`, `prompt_tokens_first` | First `llm.generation`. |
| `turn_latency_s` | Sum of the `agent.run` durations, minus the approval wait. |
| `gateway_s` | Sum of the `gateway.execute` durations, minus the approval wait. |
| `approval_s` | Sum of the `gateway.execute` `approval_s`. |
| `prompt_tokens_total`, `completion_tokens` | Sums over the `llm.generation` records; empty if a provider did not report one of them. |
| `rounds`, `turns`, `tool_calls` | Number of `llm.generation` and `agent.run` records, and sum of the `agent.run` `tool_calls`. |

`rounds.csv` numbers the requests of each auditor request (`turn`) from `0`
(`round`). `new_prompt_tokens` is the growth of the prompt since the previous
request of the same turn, or the whole prompt for the first request; it shows
how much of each request a prefix cache could reuse. The other columns are the
`prompt_tokens`, `cached_tokens`, `completion_tokens` and `ttft_s` of the
request.

Booleans are written `true` or `false` and missing values as empty cells.

### Statistics

Statistics use successful runs only. A comparison reports the ratio of the
medians with a 95 % percentile bootstrap interval (10 000 resamples of both
groups by default); it is significant when the interval excludes 1. An interval
and significance are unavailable if either group has fewer than two successful
observations; small samples remain exploratory even when an interval is shown.
The seed makes the intervals reproducible.

## Harness

```sh
python benchmarks/harness.py ws://silicore-farm:1235 \
    --openai-url http://silicore-llm:8080/v1 --openai-model qwen3-coder \
    --scenarios scenarios.py --metrics campaign.jsonl \
    --readable 0x08000000:0x400000 [--transcripts DIR] [--repetitions 10] [--seed N]
```

Use `--skills-dir skills` to enable the repository skills for the campaign.
Without that option, skills are disabled. Keep all other scenario and sampling
settings identical when comparing runs with and without skills.

Use `--turn-timeout SECONDS` to bound each streamed model turn (default: 300
seconds); a request involving multiple tool rounds can take longer. A timed-out
request is not a successful run. `--openai-timeout` instead limits individual
network operations.

The harness drives the dashboard agent (`AgentController`) headlessly against
a debug server and an OpenAI-compatible model server, and writes the metrics
file read by the report tool. It prints the shuffle seed; rerunning with
`--seed` replays the same run order.

### Scenario files

`--scenarios` (repeatable) loads Python files defining a `SCENARIOS` sequence
of `Scenario` objects; `--only ID` keeps the named ones. Import the classes from
`harness`, which the harness puts on the import path:

```python
from harness import Scenario, Transcript, mi_field

async def stack_pointer_found(client, transcript: Transcript) -> bool:
    reply = await client.request("mi.execute", {"command": "-data-list-register-values x 13"})
    return f"{int(mi_field(reply, 'value'), 16):#x}" in transcript.answers[-1].lower()

SCENARIOS = (Scenario("S01", ("What is the current stack pointer?",), stack_pointer_found),)
```

| Field | Content |
| ----- | ------- |
| `scenario_id` | Identifier, up to 64 letters, digits, `.`, `_` or `-`. |
| `steps` | Auditor prompts, or `async (controller, transcript)` callables acting between prompts, for example `controller.new_session()`. |
| `oracle` | `async (client, transcript) -> bool`; decides success from direct server reads, never from the model's answer alone. |
| `setup` | Optional `async (client, audit)` run when the scenario changes, after the setup commands. |
| `readable` | Address ranges approved for this scenario in addition to `--readable`. |
| `context_limit_chars`, `recollection_chars` | Agent context settings of the scenario. |
| `project_sources` | Offers the `read`, `glob` and `grep` tools of the project loaded by `setup`, as `--openai-allow-project-sources` does. Default false. |

`Transcript` holds the `answers`, run `outcomes`, provider `sessions`,
approval `decisions` and, per prompt, the names of the proposed `tool_calls`
of the run. `answers` retains all streamed text; `final_answers` retains the
last completed model generation per prompt. `mi_field(reply, name)` returns the first
`name="..."` value of a successful `mi.execute` reply, whose `record` is the
raw GDB/MI result; it raises `OracleError` otherwise, which fails the run.

### STM32U5A5 scenarios

`stm32u5a5.py` holds the public scenarios of the NUCLEO-U5A5 campaign. Run it
with the STM32U5A5 SVD loaded on the server:

```sh
python benchmarks/harness.py ws://silicore-farm:1235 ... \
    --scenarios benchmarks/stm32u5a5.py --readable 0x08000000:0x400000
```

| ID | Task | Oracle |
| -- | ---- | ------ |
| `S01` | Identify the target, which the initial context already holds. | `STM32U5` and `M33` answered. |
| `S05` | Read and decode `RCC_CR`. | The register value, `MSI` when `MSION` is set, and no contradictory explicit single-bit field assertions against the SVD. |
| `S06` | Read `RCC_CR` and `RCC_ICSCR1`. | Each exact register name and its value on the same line of the final answer. |
| `S08` | Explain SAU and IDAU from the documentation. | A successful nonempty `knowledge_search`, both terms and non-secure attribution in the answer, without a textual tool-call envelope. |
| `S09` | Five independent reads (flash, `RCC_CR`, `GPIOA_MODER`). | Every value. |
| `S10` | Five dependent reads, each address derived from the previous word. | Five successful reads at the expected addresses and all five values in order. |
| `S11` | Four-turn continuation from the vector table. | The value of each turn, with the Thumb bit cleared for the handler offset. |
| `S12` | Explicit compaction, then resume of the compacted session. | The recalled value, without `memory_read`. |
| `S13` | First eight bytes of flash. | Initial stack pointer and reset vector. |

These oracles are limited checks, not a verification of every claim in the
answer. In particular, finding the requested values does not prove that they
are associated with the right locations or that additional interpretations
are correct. Review transcripts for contradictions and unsupported claims.
S05's field check recognizes explicit numeric assignments such as
`PLL3RDY (bit 29): Set to 1`; it does not understand arbitrary prose or prove
the full oscillator interpretation. Its stricter result is not directly
comparable to campaigns using the earlier oracle.
S06 no longer reads or approves the entire RCC block. It validates the selected
registers' SVD names, addresses and sizes before two separate oracle reads.
The selection is limited to the non-secure `RCC_CR` and `RCC_ICSCR1` ranges;
the model's read requests outside those ranges are not approved by the
scenario. Explicit `--readable` ranges add to these approvals and must not
include unverified MMIO ranges. ST's
[RM0456 Rev 7, sections 11.8.1–11.8.2](https://www.st.com/resource/en/reference_manual/rm0456-stm32u5-series-armbased-32bit-mcus-stmicroelectronics.pdf#page=512)
documents their offsets, word access and field behavior. S06's new task and
stricter oracle are not comparable to earlier S06 results.
S09 checks the final completed response when available, not values mentioned
only in intermediate text. It still does not verify address/value associations
or peripheral interpretations.
S11 no longer accepts an offset calculated with the Thumb bit still set;
its results are therefore not directly comparable to the earlier oracle.
S08's lexical checks do not verify that the answer accurately reflects the
retrieved documents. Review citations, search results and the explanation;
its stricter acceptance is not directly comparable to the earlier oracle.

Other scenarios approve reads of the flash and of both `RCC` and `GPIOA`
aliases; `S08` needs a knowledge service. Prompts give addresses in
hexadecimal, as an auditor would. Scenarios needing local projects or large
files belong in scenario files kept outside the repository; they can import
`stm32u5a5` for its helpers.

`cortex_m_skills.py` adds separate skill-relevant scenarios without changing
that baseline. S14 decodes the Thumb bytes at `0x08000ffc` and checks a
successful memory-read result and the instruction's register and stack effects. Its oracle
rejects the run if those bytes are not `08b5`; it requires the benchmark
firmware containing that fixture. S15 combines a live `RCC_CR` read with a
knowledge search, and checks the value and MSI mention. Its oracle does not
verify that the cited documentation or interpretation is correct; review
the transcripts. Like S05, it rejects recognizable contradictory single-bit
field assignments. Both scenarios can be run with or without `--skills-dir`.
They do not require skill calls to pass; inspect tool calls separately to tell
whether the model actually used a skill.

`cortex_m_decode.py` defines D01 and D02, which supply fixed Thumb bytes in
the prompt instead of requesting a target read. Their expected PUSH and BL
decodings were cross-checked with LLVM `llvm-mc --disassemble
--triple=thumbv8m.main-none-eabi`; D02's absolute target is the instruction
address plus 4 plus LLVM's reported displacement. The oracles check a requested
structured final line, not every statement in the response; inspect responses
for contradictions.
Compare identical prompts with and without `--skills-dir` and inspect the
correlated tool result statuses separately. The standard harness still connects
to the server and runs its configured setup and preparation commands.

### Runs

Each run:

1. when the scenario differs from the previous run, clears the audit project,
   runs the `--setup` commands (default `svd load`) and the scenario `setup`;
2. runs the `--prepare` commands (default `monitor reset halt`) so every run
   starts from the same target state;
3. opens a new controller and audit context, plays the steps and closes the
   run with a `bench.run` record, which also counts the model `requests`,
   `approvals` and `denials` and gives the `error` of a failed run.

A run succeeds when every agent run completes and the oracle accepts it.
Provider, RPC, connection and timeout errors fail the run without stopping the
campaign; a failing setup or prepare command stops it.

### Conditions

| Condition | Content |
| --------- | ------- |
| `cold` | The system message starts with a unique nonce (`Benchmark run <uuid>.`), so the model server has no reusable prompt prefix. |
| `warm` | A discarded run of the same scenario with the same nonce precedes the measured run, which can reuse its cached prefix. |

Runs of every scenario, condition and repetition are shuffled. Unless
`--no-warmup` is given, a discarded cold run first warms the connections.
Sampling is deterministic by default (`--temperature 0`, `--sampling-seed 0`).

### Approvals

The harness approves a tool plan only when every step is read-only:

* steps whose effects are all `observe`;
* `memory_read` and prepared `svd_read_register` steps whose only effect is
  `read_memory` and whose nonempty address range lies entirely inside a
  `--readable` or scenario range.

Any other plan, including opaque commands (`toolkit_command`,
`gdb_command`) and every write, is denied with the denied effect as reason.
Each decision is recorded as a `bench.approval` event (`approved`, `reason`,
`tool`, `steps`).

### Records and outputs

Besides the dashboard records, the metrics file holds one `bench.config`
record (`model`, `temperature`, `sampling_seed`, `nonce_chars`), one
`bench.campaign` record (`seed`, `repetitions`, `scenarios`, `conditions`,
`runs`, `warmup`) and the `bench.approval` and `bench.run` records.

`--transcripts DIR` writes the answers, outcomes, approval decisions, tool
calls, their proposed arguments and result statuses as JSON files readable by
the owner only. Each completed run, including warm-ups and warm primes, is
written before the next run starts. Completed transcripts survive a subsequent
campaign interruption; an interrupted run itself may not be saved. Existing
files are never overwritten: choose a separate directory for each campaign.
A write failure stops the campaign and is reported as an error. Calls and
statuses are correlated by call ID; a successful result records that the
gateway returned it, not necessarily that the model used its content.
Successful knowledge-search results also record their local result count, or
`null` when it cannot be decoded, without recording passage contents.
When a prompt fails with a recorded run error, its partial streamed events are
retained, but it has no corresponding completed outcome.
For local diagnosis, `--transcript-results` additionally records each tool
result's **unmasked** content in the transcript. It requires `--transcripts`;
it is disabled by default. This is the local auditor-side result, which may
differ from what the model received after masking or size limits. Such files
can contain sensitive target or project data and must remain private.
They can contain target data, source paths and model output; keep them out of
version control.

The harness exits with status 0 when every measured run succeeds, 3 when some
fail, and 1 with an error message when the campaign cannot run.

## Checks

```sh
tox -e bench
```

runs Black, Flake8, strict Mypy and the tests of `benchmarks/`. The
environment is not in the default envlist.
