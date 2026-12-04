# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Benchmark runs are rebuilt from metrics records and compared with bootstrap intervals."""

import csv
import json
from pathlib import Path
from typing import Any

import pytest

import report


class Writer:
    """Write metrics records of one recorder, as the dashboard does."""

    def __init__(self, lines: list[str], recorder: str = "r1") -> None:
        self.lines = lines
        self.recorder = recorder

    def __call__(
        self, stage: str, duration_s: float | None = None, status: str = "ok", **attrs: Any
    ) -> None:
        record = {
            "schema": 1,
            "run": self.recorder,
            "seq": len(self.lines),
            "t": 0.0,
            "stage": stage,
            "status": status,
            "duration_s": duration_s,
            "session": "s",
            "round": None,
            "attrs": attrs,
        }
        self.lines.append(json.dumps(record))


def _generation(write: Writer, prompt: int | None, ttft: float, completion: int = 10) -> None:
    write(
        "llm.generation",
        1.0,
        prompt_tokens=prompt,
        completion_tokens=None if prompt is None else completion,
        cached_tokens=None,
        ttft_s=ttft,
    )


def _scenario(
    write: Writer,
    condition: str,
    run: int,
    *,
    scale: float = 1.0,
    success: bool = True,
    discarded: bool = False,
) -> None:
    write("session.open", 2.0 * scale)
    write("audit.refresh", 0.5)
    _generation(write, 1000, 0.8 * scale)
    write("gateway.execute", 0.7, steps=1, approval_s=0.5)
    _generation(write, 1200, 0.3 * scale)
    write("agent.run", 3.0 * scale, reason="completed", rounds=1, tool_calls=1)
    attrs: dict[str, Any] = {"scenario": "S05", "condition": condition, "run": run}
    write("bench.run", 9.0, success=success, discarded=discarded, **attrs)


def _write(path: Path, lines: list[str]) -> Path:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_runs_and_rounds_are_rebuilt_per_bench_record(tmp_path: Path) -> None:
    lines: list[str] = []
    first, other = Writer(lines), Writer(lines, "r2")
    first("metrics.start")
    _scenario(first, "cold", 0, discarded=True)
    other("session.open", 50.0)
    _scenario(first, "cold", 1)
    _generation(first, 900, 0.4)
    _generation(first, 950, 0.2)
    first("agent.run", 1.5, reason="completed", rounds=1, tool_calls=2)
    first("bench.run", 1.0, scenario="S11", condition="warm", run=2, success=False)
    runs, rounds = report.load([_write(tmp_path / "m.jsonl", lines)])

    assert runs[0] == {
        "scenario": "S05",
        "condition": "cold",
        "run": "1",
        "success": "true",
        "init_s": "2",
        "audit_s": "0.5",
        "first_ttft_s": "0.8",
        "turn_latency_s": "2.5",
        "gateway_s": "0.2",
        "approval_s": "0.5",
        "prompt_tokens_first": "1000",
        "prompt_tokens_total": "2200",
        "completion_tokens": "20",
        "rounds": "2",
        "turns": "1",
        "tool_calls": "1",
    }
    assert runs[1]["init_s"] == "" and runs[1]["success"] == "false"
    assert (runs[1]["rounds"], runs[1]["turns"], runs[1]["tool_calls"]) == ("2", "1", "2")
    assert [(r["run"], r["turn"], r["round"], r["new_prompt_tokens"]) for r in rounds] == [
        ("1", "0", "0", "1000"),
        ("1", "0", "1", "200"),
        ("2", "0", "0", "900"),
        ("2", "0", "1", "50"),
    ]


def test_turns_restart_rounds_and_missing_usage_leaves_totals_empty(tmp_path: Path) -> None:
    lines: list[str] = []
    write = Writer(lines)
    _generation(write, 100, 0.1)
    write("agent.run", 1.0, tool_calls=0)
    _generation(write, None, 0.1)
    _generation(write, 300, 0.1)
    write("agent.run", 1.0, tool_calls=0)
    write("bench.run", 2.0, scenario="S11", condition="cold", run=0, success=True)
    (run,), rounds = report.load([_write(tmp_path / "m.jsonl", lines)])

    assert run["prompt_tokens_total"] == "" and run["prompt_tokens_first"] == "100"
    assert (run["turns"], run["rounds"], run["turn_latency_s"]) == ("2", "3", "2")
    assert [(r["turn"], r["round"], r["new_prompt_tokens"]) for r in rounds] == [
        ("0", "0", "100"),
        ("1", "0", ""),
        ("1", "1", ""),
    ]


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ("not json", "m.jsonl:2"),
        (json.dumps({"schema": 2, "run": "r", "stage": "x", "attrs": {}}), "schema 2"),
        (json.dumps({"schema": 1, "run": "r", "stage": "x"}), "missing run, stage or attrs"),
        (
            json.dumps(
                {"schema": 1, "run": "r1", "stage": "bench.run", "attrs": {"scenario": "S"}}
            ),
            "text scenario and condition",
        ),
        (
            json.dumps(
                {
                    "schema": 1,
                    "run": "r1",
                    "stage": "bench.run",
                    "attrs": {"scenario": "S", "condition": "cold", "run": 0},
                }
            ),
            "boolean success",
        ),
    ],
)
def test_invalid_records_are_reported_with_their_line(
    tmp_path: Path, line: str, message: str
) -> None:
    lines: list[str] = []
    Writer(lines)("metrics.start")
    lines.append(line)
    with pytest.raises(report.ReportError, match=message):
        report.load([_write(tmp_path / "m.jsonl", lines)])


def test_ratio_of_medians_has_a_bootstrap_interval() -> None:
    assert report.ratio_of_medians([2.0, 2.0], [2.0, 2.0], resamples=50) == (1.0, 1.0, 1.0)
    ratio, low, high = report.ratio_of_medians(
        [10.0, 11.0, 9.0, 10.5, 9.5], [5.0, 5.5, 4.5, 5.2, 4.8], resamples=2000
    ) or (0.0, 0.0, 0.0)
    assert ratio == pytest.approx(0.5) and low <= ratio <= high < 1
    assert report.ratio_of_medians([0.0, 0.0], [1.0]) is None


def test_comparison_with_one_observation_has_no_significance() -> None:
    baseline = [{"scenario": "S01", "condition": "cold", "success": "true", "init_s": "10"}]
    measured = [{"scenario": "S01", "condition": "cold", "success": "true", "init_s": "5"}]
    (row,) = report.compare(baseline, measured, ["init_s"])
    assert float(row["ratio"]) == 0.5
    assert row["ci_low"] == row["ci_high"] == row["significant"] == ""
    assert "| n/a | n/a |" in "\n".join(report._comparison_table([row], "Comparison"))
    assert report.ratio_of_medians([], [1.0]) is None


def test_describe_gives_quartiles_and_handles_one_value() -> None:
    assert report.describe([4.0, 1.0, 3.0, 2.0, 5.0]) == {
        "n": 5,
        "median": 3.0,
        "q1": 2.0,
        "q3": 4.0,
        "min": 1.0,
        "max": 5.0,
    }
    assert report.describe([7.0])["q1"] == report.describe([7.0])["q3"] == 7.0


def _read(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def test_command_writes_tables_summary_and_baseline_comparison(tmp_path: Path) -> None:
    def campaign(name: str, scale: float) -> Path:
        lines: list[str] = []
        write = Writer(lines)
        for run in range(5):
            _scenario(write, "cold", run, scale=scale * (1 + run / 50))
            _scenario(write, "warm", run, scale=scale * 0.5 * (1 + run / 50))
        _scenario(write, "warm", 5, scale=scale * 10, success=False)
        return _write(tmp_path / f"{name}.jsonl", lines)

    baseline_dir, optimized_dir = tmp_path / "baseline", tmp_path / "optimized"
    assert report.main([str(campaign("b", 1.0)), "--output", str(baseline_dir)]) == 0
    arguments = [str(campaign("o", 0.5)), "--output", str(optimized_dir), "--resamples", "500"]
    assert report.main([*arguments, "--baseline", str(baseline_dir / "runs.csv")]) == 0

    assert len(_read(optimized_dir / "runs.csv")) == 11
    assert len(_read(optimized_dir / "rounds.csv")) == 22
    comparison = {
        (row["condition"], row["metric"]): row for row in _read(optimized_dir / "comparison.csv")
    }
    init = comparison[("warm", "init_s")]
    assert float(init["ratio"]) == pytest.approx(0.5)
    assert init["significant"] == "true" and init["n"] == init["n_reference"] == "5"
    assert comparison[("cold", "prompt_tokens_total")]["significant"] == "false"
    text = (optimized_dir / "summary.md").read_text(encoding="utf-8")
    assert "| S05 | warm | 6 | 5 | 83% |" in text
    assert "## Failed runs" in text and "| S05 | warm | 5 |" in text
    assert "## Warm compared with cold" in text and "## Compared with the baseline" in text
    assert not (baseline_dir / "comparison.csv").exists()


def test_command_rejects_metrics_without_bench_runs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines: list[str] = []
    Writer(lines)("metrics.start")
    with pytest.raises(SystemExit) as stopped:
        report.main([str(_write(tmp_path / "m.jsonl", lines)), "--output", str(tmp_path)])
    assert stopped.value.code == 1
    assert "no bench.run record" in capsys.readouterr().err
