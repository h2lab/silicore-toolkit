# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Aggregate agent benchmark metrics into per-run tables and summary statistics.

Usage::

    python benchmarks/report.py metrics.jsonl [more.jsonl ...] --output DIR
    python benchmarks/report.py metrics.jsonl --output DIR --baseline baseline/runs.csv

The inputs are ``--metrics`` files of ``silicore-dashboard`` in which the benchmark
harness closes each scenario run with a ``bench.run`` record. The records of a run
are those written by the same recorder after its previous ``bench.run`` record. The
``bench.run`` attributes are ``scenario``, ``condition``, ``run`` and ``success``;
runs with ``discarded: true`` (warm-up runs) are left out.

The output directory receives ``runs.csv`` (one row per run), ``rounds.csv`` (one
row per model request) and ``summary.md``. With ``--baseline``, ``comparison.csv``
compares the medians of successful runs with those of the baseline ``runs.csv``.
"""

import argparse
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
import csv
from dataclasses import dataclass
import json
import math
from pathlib import Path
import random
import statistics
from typing import Any

SCHEMA_VERSION = 1
RESAMPLES = 10_000
CONFIDENCE = 0.95

RUN_COLUMNS = (
    "scenario",
    "condition",
    "run",
    "success",
    "init_s",
    "audit_s",
    "first_ttft_s",
    "turn_latency_s",
    "gateway_s",
    "approval_s",
    "prompt_tokens_first",
    "prompt_tokens_total",
    "completion_tokens",
    "rounds",
    "turns",
    "tool_calls",
)
ROUND_COLUMNS = (
    "scenario",
    "condition",
    "run",
    "turn",
    "round",
    "prompt_tokens",
    "new_prompt_tokens",
    "cached_tokens",
    "completion_tokens",
    "ttft_s",
)
COMPARISON_COLUMNS = (
    "scenario",
    "condition",
    "reference",
    "metric",
    "reference_median",
    "median",
    "ratio",
    "ci_low",
    "ci_high",
    "significant",
    "n_reference",
    "n",
)
METRICS = (
    "init_s",
    "first_ttft_s",
    "turn_latency_s",
    "gateway_s",
    "prompt_tokens_first",
    "prompt_tokens_total",
    "completion_tokens",
    "rounds",
    "tool_calls",
)
CONDITION_METRICS = ("init_s", "first_ttft_s", "turn_latency_s")

Row = dict[str, str]
Record = dict[str, Any]
Value = int | float | bool | str | None


class ReportError(ValueError):
    """The metrics cannot be aggregated; the message names the offending input."""


@dataclass(frozen=True)
class Group:
    """Key of the runs sharing a scenario and a condition."""

    scenario: str
    condition: str


def _number(record: Record, key: str) -> float | None:
    value = record.get(key) if key == "duration_s" else record["attrs"].get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ReportError(f"{record['stage']}: {key} must be a number")
    return value


def _total(data: Iterable[float | None]) -> float | None:
    """Sum the values, or None when any of them is missing."""
    collected = list(data)
    if any(value is None for value in collected):
        return None
    return sum(value for value in collected if value is not None)


def _cell(value: Value) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() else f"{value:.6f}".rstrip("0")
    return str(value)


def _row(data: dict[str, Value], columns: Sequence[str]) -> Row:
    return {column: _cell(data.get(column)) for column in columns}


def _turns(records: list[Record]) -> list[list[Record]]:
    """Split the generations by auditor request, each closed by an ``agent.run`` record."""
    turns: list[list[Record]] = [[]]
    for record in records:
        if record["stage"] == "llm.generation":
            turns[-1].append(record)
        elif record["stage"] == "agent.run":
            turns.append([])
    return [turn for turn in turns if turn]


def _run(records: list[Record], bench: Record) -> tuple[Row, list[Row]]:
    attrs = bench["attrs"]
    labels: dict[str, Value] = {key: attrs.get(key) for key in ("scenario", "condition", "run")}
    if not all(isinstance(labels[key], str) for key in ("scenario", "condition")):
        raise ReportError("bench.run requires text scenario and condition attributes")
    if isinstance(labels["run"], bool) or not isinstance(labels["run"], int):
        raise ReportError("bench.run requires an integer run attribute")
    if not isinstance(attrs.get("success"), bool):
        raise ReportError("bench.run requires a boolean success attribute")

    def stage(name: str) -> list[Record]:
        return [record for record in records if record["stage"] == name]

    opened, audits, finished = stage("session.open"), stage("audit.refresh"), stage("agent.run")
    executions = stage("gateway.execute")
    turns = _turns(records)
    generations = [generation for turn in turns for generation in turn]
    first = generations[0] if generations else None
    approval = sum(_number(record, "approval_s") or 0.0 for record in executions)
    latency = _total(_number(record, "duration_s") for record in finished) if finished else None
    gateway = _total(_number(record, "duration_s") for record in executions)
    run: dict[str, Value] = {
        **labels,
        "success": attrs["success"],
        "init_s": _number(opened[0], "duration_s") if opened else None,
        "audit_s": _number(audits[0], "duration_s") if audits else None,
        "first_ttft_s": _number(first, "ttft_s") if first else None,
        "turn_latency_s": None if latency is None else latency - approval,
        "gateway_s": None if gateway is None else gateway - approval,
        "approval_s": approval,
        "prompt_tokens_first": _number(first, "prompt_tokens") if first else None,
        "prompt_tokens_total": (
            _total(_number(g, "prompt_tokens") for g in generations) if generations else None
        ),
        "completion_tokens": (
            _total(_number(g, "completion_tokens") for g in generations) if generations else None
        ),
        "rounds": len(generations),
        "turns": len(finished),
        "tool_calls": sum(_number(record, "tool_calls") or 0 for record in finished),
    }
    rounds: list[Row] = []
    for turn_index, turn in enumerate(turns):
        previous: float | None = 0.0
        for round_index, generation in enumerate(turn):
            prompt = _number(generation, "prompt_tokens")
            measured: dict[str, Value] = {
                **labels,
                "turn": turn_index,
                "round": round_index,
                "prompt_tokens": prompt,
                "new_prompt_tokens": (
                    None if prompt is None or previous is None else prompt - previous
                ),
                "cached_tokens": _number(generation, "cached_tokens"),
                "completion_tokens": _number(generation, "completion_tokens"),
                "ttft_s": _number(generation, "ttft_s"),
            }
            rounds.append(_row(measured, ROUND_COLUMNS))
            previous = prompt
    return _row(run, RUN_COLUMNS), rounds


def _record(line: str) -> Record:
    record = json.loads(line)
    if (
        not isinstance(record, dict)
        or not isinstance(record.get("run"), str)
        or not isinstance(record.get("stage"), str)
        or not isinstance(record.get("attrs"), dict)
    ):
        raise ValueError("missing run, stage or attrs")
    if record.get("schema") != SCHEMA_VERSION:
        raise ValueError(f"unsupported schema {record.get('schema')!r}")
    return record


def load(paths: Iterable[Path]) -> tuple[list[Row], list[Row]]:
    """Return the run and round rows of every kept ``bench.run`` in ``paths``.

    Parameters
    ----------
    paths : iterable of Path
        ``--metrics`` JSON Lines files, read in order.

    Returns
    -------
    tuple of list
        The ``runs.csv`` rows and the ``rounds.csv`` rows.

    Raises
    ------
    ReportError
        A line is not a metrics record of the supported schema, or a ``bench.run``
        record lacks its labels.
    OSError
        A file cannot be read.
    """
    pending: dict[str, list[Record]] = defaultdict(list)
    runs: list[Row] = []
    rounds: list[Row] = []
    for path in paths:
        with path.open(encoding="utf-8") as stream:
            for number, line in enumerate(stream, 1):
                try:
                    record = _record(line)
                    if record["stage"] != "bench.run":
                        pending[record["run"]].append(record)
                        continue
                    records, pending[record["run"]] = pending[record["run"]], []
                    if record["attrs"].get("discarded") is True:
                        continue
                    run, run_rounds = _run(records, record)
                except (ValueError, TypeError) as error:
                    raise ReportError(f"{path}:{number}: {error}") from error
                runs.append(run)
                rounds.extend(run_rounds)
    return runs, rounds


def write_csv(path: Path, rows: Iterable[Row], columns: Sequence[str]) -> None:
    """Write ``rows`` with a header, in the column order given."""
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def read_csv(path: Path) -> list[Row]:
    """Read a ``runs.csv`` written by this tool.

    Raises
    ------
    ReportError
        The file lacks the ``scenario``, ``condition`` or ``success`` column.
    """
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        if not {"scenario", "condition", "success"} <= set(reader.fieldnames or ()):
            raise ReportError(f"{path}: not a runs.csv file")
        return list(reader)


def values(rows: Iterable[Row], metric: str) -> list[float]:
    """Return the non-empty values of ``metric`` in ``rows``."""
    return [float(row[metric]) for row in rows if row.get(metric, "")]


def groups(rows: Iterable[Row]) -> dict[Group, list[Row]]:
    """Group rows by scenario and condition, in sorted order."""
    grouped: dict[Group, list[Row]] = defaultdict(list)
    for row in rows:
        grouped[Group(row["scenario"], row["condition"])].append(row)
    return dict(sorted(grouped.items(), key=lambda item: (item[0].scenario, item[0].condition)))


def _succeeded(rows: Iterable[Row]) -> list[Row]:
    return [row for row in rows if row["success"] == "true"]


def describe(data: Sequence[float]) -> dict[str, float]:
    """Return the count, median, quartiles and extremes of a non-empty sample."""
    ordered = sorted(data)
    if len(ordered) > 1:
        q1, _, q3 = statistics.quantiles(ordered, n=4, method="inclusive")
    else:
        q1 = q3 = ordered[0]
    return {
        "n": len(ordered),
        "median": statistics.median(ordered),
        "q1": q1,
        "q3": q3,
        "min": ordered[0],
        "max": ordered[-1],
    }


def _percentile(ordered: Sequence[float], fraction: float) -> float:
    position = fraction * (len(ordered) - 1)
    low = math.floor(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def ratio_of_medians(
    reference: Sequence[float],
    measured: Sequence[float],
    *,
    resamples: int = RESAMPLES,
    rng: random.Random | None = None,
) -> tuple[float, float, float] | None:
    """Return the ratio of medians ``measured / reference`` and its bootstrap interval.

    Parameters
    ----------
    reference, measured : sequence of float
        The two samples, resampled independently with replacement.
    resamples : int
        Number of bootstrap resamples.
    rng : random.Random, optional
        Generator to use; a generator seeded with 0 by default.

    Returns
    -------
    tuple of float or None
        The ratio and the bounds of the central ``CONFIDENCE`` share of the
        resampled ratios, or None when a sample is empty or the reference
        median is zero.
    """
    if not reference or not measured or statistics.median(reference) == 0:
        return None
    generator = rng or random.Random(0)
    ratios = []
    for _ in range(resamples):
        base = statistics.median(generator.choices(reference, k=len(reference)))
        current = statistics.median(generator.choices(measured, k=len(measured)))
        if base:
            ratios.append(current / base)
    ratios.sort()
    tail = (1 - CONFIDENCE) / 2
    ratio = statistics.median(measured) / statistics.median(reference)
    return ratio, _percentile(ratios, tail), _percentile(ratios, 1 - tail)


def compare(
    reference: list[Row],
    measured: list[Row],
    metrics: Sequence[str],
    resamples: int = RESAMPLES,
    seed: int = 0,
    key: Callable[[Group], Group] = lambda group: group,
) -> list[Row]:
    """Compare the successful runs of each group with the reference group ``key(group)``.

    A ratio is significant when its interval excludes 1. Intervals and
    significance are unavailable when either sample has fewer than two
    observations. Groups without a reference and metrics without values on
    both sides are left out.
    """
    rng = random.Random(seed)
    baseline = groups(_succeeded(reference))
    rows: list[Row] = []
    for group, runs in groups(_succeeded(measured)).items():
        base_runs = baseline.get(key(group))
        if base_runs is None:
            continue
        for metric in metrics:
            base, current = values(base_runs, metric), values(runs, metric)
            if not base or not current or statistics.median(base) == 0:
                continue
            ratio = statistics.median(current) / statistics.median(base)
            interval = (
                ratio_of_medians(base, current, resamples=resamples, rng=rng)
                if len(base) >= 2 and len(current) >= 2
                else None
            )
            low, high = (interval[1], interval[2]) if interval is not None else (None, None)
            entry: dict[str, Value] = {
                "scenario": group.scenario,
                "condition": group.condition,
                "reference": key(group).condition,
                "metric": metric,
                "reference_median": statistics.median(base),
                "median": statistics.median(current),
                "ratio": ratio,
                "ci_low": low,
                "ci_high": high,
                "significant": (
                    not low <= 1 <= high if low is not None and high is not None else None
                ),
                "n_reference": len(base),
                "n": len(current),
            }
            rows.append(_row(entry, COMPARISON_COLUMNS))
    return rows


def _format(metric: str, value: float) -> str:
    return f"{value:.3f}" if metric.endswith("_s") else f"{value:g}"


def _comparison_table(rows: list[Row], title: str) -> list[str]:
    lines = [
        f"## {title}",
        "",
        "| Scenario | Condition | Reference | Metric | Reference median | Median | Ratio "
        "| 95 % CI | Significant |",
        "| --- | --- | --- | --- | ---: | ---: | ---: | --- | --- |",
    ]
    for row in rows:
        metric = row["metric"]
        interval = (
            f"[{float(row['ci_low']):.2f}, {float(row['ci_high']):.2f}]"
            if row["ci_low"] and row["ci_high"]
            else "n/a"
        )
        significant = {"true": "yes", "false": "no"}.get(row["significant"], "n/a")
        lines.append(
            f"| {row['scenario']} | {row['condition']} | {row['reference']} | {metric} "
            f"| {_format(metric, float(row['reference_median']))} "
            f"| {_format(metric, float(row['median']))} | {float(row['ratio']):.2f} "
            f"| {interval} | {significant} |"
        )
    return lines + [""]


def summary(runs: list[Row], conditions: list[Row], comparison: list[Row] | None = None) -> str:
    """Render run counts, statistics of successful runs, failed runs and comparisons."""
    grouped = groups(runs)
    lines = [
        "# Benchmark summary",
        "",
        "## Runs",
        "",
        "| Scenario | Condition | Runs | Successful | Success rate |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    for group, rows in grouped.items():
        succeeded = len(_succeeded(rows))
        lines.append(
            f"| {group.scenario} | {group.condition} | {len(rows)} | {succeeded} "
            f"| {succeeded / len(rows):.0%} |"
        )
    lines.append("")
    for metric in METRICS:
        table = []
        for group, rows in grouped.items():
            data = values(_succeeded(rows), metric)
            if not data:
                continue
            stats = describe(data)
            table.append(
                f"| {group.scenario} | {group.condition} | {stats['n']:g} "
                f"| {_format(metric, stats['median'])} "
                f"| {_format(metric, stats['q1'])}-{_format(metric, stats['q3'])} "
                f"| {_format(metric, stats['min'])} | {_format(metric, stats['max'])} |"
            )
        if table:
            lines += [
                f"## {metric} (successful runs)",
                "",
                "| Scenario | Condition | n | Median | IQR | Min | Max |",
                "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
                *table,
                "",
            ]
    failed = [row for row in runs if row["success"] != "true"]
    if failed:
        lines += [
            "## Failed runs",
            "",
            "| Scenario | Condition | Run | Turn latency (s) | Rounds |",
            "| --- | --- | ---: | ---: | ---: |",
            *(
                f"| {row['scenario']} | {row['condition']} | {row['run']} "
                f"| {row['turn_latency_s'] or '-'} | {row['rounds']} |"
                for row in failed
            ),
            "",
        ]
    if conditions:
        lines += _comparison_table(conditions, "Warm compared with cold")
    if comparison is not None:
        lines += _comparison_table(comparison, "Compared with the baseline")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line and return the exit status."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("metrics", nargs="+", type=Path, help="--metrics JSON Lines files")
    parser.add_argument("--output", type=Path, required=True, help="output directory")
    parser.add_argument("--baseline", type=Path, help="runs.csv of the baseline campaign")
    parser.add_argument("--resamples", type=int, default=RESAMPLES, help="bootstrap resamples")
    parser.add_argument("--seed", type=int, default=0, help="bootstrap random seed")
    arguments = parser.parse_args(argv)
    if arguments.resamples < 1:
        parser.error("--resamples must be positive")
    try:
        runs, rounds = load(arguments.metrics)
        baseline = read_csv(arguments.baseline) if arguments.baseline else None
    except (OSError, ReportError) as error:
        parser.exit(1, f"report: {error}\n")
    if not runs:
        parser.exit(1, "report: no bench.run record found\n")
    output: Path = arguments.output
    output.mkdir(parents=True, exist_ok=True)
    write_csv(output / "runs.csv", runs, RUN_COLUMNS)
    write_csv(output / "rounds.csv", rounds, ROUND_COLUMNS)
    conditions = [
        row
        for row in compare(
            runs,
            runs,
            CONDITION_METRICS,
            arguments.resamples,
            arguments.seed,
            key=lambda group: Group(group.scenario, "cold"),
        )
        if row["condition"] != "cold"
    ]
    comparison = None
    if baseline is not None:
        comparison = compare(baseline, runs, METRICS, arguments.resamples, arguments.seed)
        write_csv(output / "comparison.csv", comparison, COMPARISON_COLUMNS)
    (output / "summary.md").write_text(
        summary(runs, conditions, comparison) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
