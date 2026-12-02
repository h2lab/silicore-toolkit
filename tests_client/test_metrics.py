# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

import asyncio
import io
import json
from pathlib import Path
import stat
from typing import Any

import pytest

from silicore_dashboard.metrics import (
    JsonlMetricsRecorder,
    MetricsError,
    MetricsRecorder,
    MetricStatus,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def _records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_jsonl_records_spans_with_monotonic_offsets(tmp_path: Path) -> None:
    clock = FakeClock()
    path = tmp_path / "metrics.jsonl"
    recorder = JsonlMetricsRecorder.open(path, clock)
    clock.now = 101.5
    with recorder.span("session.open", session="s1", provider="openai") as span:
        clock.now = 103.75
        span.set(prompt_chars=1200)
    recorder.record("llm.round", session="s1", round_index=2, prompt_tokens=12347)
    recorder.close()

    start, opened, event, stop = _records(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert start["stage"] == "metrics.start" and start["t"] == 0.0
    assert start["attrs"]["started_at"].endswith("+00:00")
    assert {record["run"] for record in (start, opened, event, stop)} == {recorder.run_id}
    assert [record["seq"] for record in (start, opened, event, stop)] == [0, 1, 2, 3]
    assert opened == {
        "schema": 1,
        "run": recorder.run_id,
        "seq": 1,
        "t": 3.75,
        "stage": "session.open",
        "status": "ok",
        "duration_s": 2.25,
        "session": "s1",
        "round": None,
        "attrs": {"provider": "openai", "prompt_chars": 1200},
    }
    assert event["round"] == 2 and event["duration_s"] is None
    assert stop["stage"] == "metrics.stop" and stop["attrs"] == {"records": 4}
    assert not recorder.enabled


def test_runs_append_to_an_existing_file(tmp_path: Path) -> None:
    path = tmp_path / "metrics.jsonl"
    first = JsonlMetricsRecorder.open(path)
    first.close()
    second = JsonlMetricsRecorder.open(path)
    second.close()
    second.close()
    assert [record["run"] for record in _records(path)] == [first.run_id] * 2 + [second.run_id] * 2


@pytest.mark.parametrize(
    ("error", "status", "attrs"),
    [
        (RuntimeError("detail"), MetricStatus.ERROR, {"error": "RuntimeError"}),
        (asyncio.CancelledError(), MetricStatus.CANCELLED, {}),
    ],
)
def test_span_records_failures_without_their_message(
    tmp_path: Path, error: BaseException, status: MetricStatus, attrs: dict[str, str]
) -> None:
    path = tmp_path / "metrics.jsonl"
    recorder = JsonlMetricsRecorder.open(path)
    with pytest.raises(type(error)):
        with recorder.span("gateway.dispatch"):
            raise error
    recorder.close()
    record = _records(path)[1]
    assert record["status"] == status.value
    assert record["attrs"] == attrs
    assert "detail" not in path.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("stage", "attributes"),
    [
        ("Session open", {}),
        ("session.", {}),
        ("session.open", {"Prompt": 1}),
        ("session.open", {"prompt": "x" * 129}),
        ("session.open", {"ratio": float("nan")}),
        ("session.open", {"payload": {"nested": 1}}),
        ("session.open", {"items": [1]}),
    ],
)
@pytest.mark.parametrize("enabled", [False, True])
def test_disabled_and_enabled_recorders_reject_content_and_invalid_names(
    tmp_path: Path, stage: str, attributes: dict[str, Any], enabled: bool
) -> None:
    recorder = JsonlMetricsRecorder.open(tmp_path / "m.jsonl") if enabled else MetricsRecorder()
    with pytest.raises(ValueError):
        recorder.record(stage, **attributes)
    with pytest.raises(ValueError):
        with recorder.span(stage, **attributes):
            pass
    recorder.close()


def test_disabled_recorder_measures_nothing() -> None:
    recorder = MetricsRecorder()
    with recorder.span("session.open") as span:
        span.set(prompt_chars=1)
    recorder.record("llm.round", status=MetricStatus.ERROR, prompt_tokens=1)
    recorder.close()
    assert not recorder.enabled
    with pytest.raises(ValueError):
        recorder.record("llm.round", status="unknown")  # type: ignore[arg-type]


class FailingStream(io.StringIO):
    def __init__(self) -> None:
        super().__init__()
        self.writes = 0

    def write(self, text: str) -> int:
        self.writes += 1
        if self.writes > 1:
            raise OSError(28, "No space left on device")
        return super().write(text)


def test_write_failure_stops_recording_and_is_reported_on_close() -> None:
    stream = FailingStream()
    recorder = JsonlMetricsRecorder(stream, Path("metrics.jsonl"))
    recorder.record("llm.round", prompt_tokens=1)
    assert not recorder.enabled
    recorder.record("llm.round", prompt_tokens=2)
    assert stream.writes == 2
    with pytest.raises(MetricsError, match="metrics.jsonl: No space left on device"):
        recorder.close()
