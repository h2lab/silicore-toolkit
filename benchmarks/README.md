<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# Agent benchmarks

These tools turn the `--metrics` files of `silicore-dashboard` (see
[Performance metrics](../doc/llm.md#performance-metrics)) into tables and
statistics to compare agent configurations, for example before and after an
optimization. They use the standard library only and are not part of the
installed package.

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
| `discarded` | Optional; `true` for warm-up runs, which the report leaves out. |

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
groups by default); it is significant when the interval excludes 1. The seed
makes the intervals reproducible.

## Checks

```sh
tox -e bench
```

runs Black, Flake8, strict Mypy and the tests of `benchmarks/`. The
environment is not in the default envlist.
