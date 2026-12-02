# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Optional timestamped performance metrics of the agent, written as JSON Lines."""

import asyncio
from collections.abc import Callable, Iterator
import contextlib
from datetime import UTC, datetime
from enum import StrEnum, auto, unique
from importlib.metadata import PackageNotFoundError, version
import json
import math
import os
from pathlib import Path
import re
import time
from typing import IO, Self
from uuid import uuid4

SCHEMA_VERSION = 1
MAX_TEXT_ATTRIBUTE = 128
BYTES_PER_TOKEN = 4
MetricValue = int | float | bool | str | None

_NAME = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*")
_ATTRIBUTE = re.compile(r"[a-z][a-z0-9_]*")


@unique
class MetricStatus(StrEnum):
    """Outcome of a measured stage."""

    OK = auto()
    ERROR = auto()
    CANCELLED = auto()


class MetricsError(RuntimeError):
    """Metrics could not be written completely; the message is safe to display."""


def _validated(attributes: dict[str, MetricValue]) -> dict[str, MetricValue]:
    for key, value in attributes.items():
        if not _ATTRIBUTE.fullmatch(key):
            raise ValueError(f"invalid metric attribute name: {key!r}")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError(f"metric attribute {key} must be finite")
        if isinstance(value, str) and len(value) > MAX_TEXT_ATTRIBUTE:
            raise ValueError(f"metric attribute {key} exceeds {MAX_TEXT_ATTRIBUTE} characters")
        if value is not None and not isinstance(value, (bool, int, float, str)):
            raise ValueError(f"metric attribute {key} must be a number, boolean or short text")
    return attributes


def _stage(stage: str) -> str:
    if not _NAME.fullmatch(stage):
        raise ValueError(f"invalid metric stage: {stage!r}")
    return stage


def estimated_tokens(size: int) -> int:
    """Estimate the tokens of ``size`` bytes or characters of English text and JSON.

    Parameters
    ----------
    size : int
        Bytes or characters to estimate.

    Returns
    -------
    int
        ``size / BYTES_PER_TOKEN``, rounded up. Tokenizers differ by model, so
        records carrying this estimate also carry ``estimated=true``; the
        tokens counted by the provider are authoritative when it reports them.
    """
    return math.ceil(size / BYTES_PER_TOKEN)


class MetricSpan:
    """Attributes of a measured stage, completed while the stage runs."""

    def __init__(self, attributes: dict[str, MetricValue]) -> None:
        self.attributes = attributes

    def set(self, **attributes: MetricValue) -> None:
        """Add or replace attributes recorded when the stage ends."""
        self.attributes.update(_validated(attributes))


class MetricsRecorder:
    """Disabled recorder: validates calls and records nothing.

    Attributes are restricted to numbers, booleans and identifiers of at most
    ``MAX_TEXT_ATTRIBUTE`` characters, so that prompts, results and target data
    cannot be written to metrics by mistake.
    """

    @property
    def enabled(self) -> bool:
        """Whether records are written."""
        return False

    def record(
        self,
        stage: str,
        *,
        duration_s: float | None = None,
        session: str | None = None,
        round_index: int | None = None,
        status: MetricStatus = MetricStatus.OK,
        **attributes: MetricValue,
    ) -> None:
        """Record one event, or one completed stage when ``duration_s`` is given."""
        _stage(stage)
        MetricStatus(status)
        _validated(attributes)

    @contextlib.contextmanager
    def span(
        self,
        stage: str,
        *,
        session: str | None = None,
        round_index: int | None = None,
        **attributes: MetricValue,
    ) -> Iterator[MetricSpan]:
        """Measure the enclosed block.

        On exit by exception, the status is ``error`` with the exception class
        name as ``error`` attribute, or ``cancelled`` on task cancellation.
        """
        _stage(stage)
        measured = MetricSpan(_validated(attributes))
        start = self._now()
        status = MetricStatus.OK
        try:
            yield measured
        except asyncio.CancelledError:
            status = MetricStatus.CANCELLED
            raise
        except BaseException as error:
            status = MetricStatus.ERROR
            measured.attributes["error"] = type(error).__name__
            raise
        finally:
            self.record(
                stage,
                duration_s=self._now() - start,
                session=session,
                round_index=round_index,
                status=status,
                **measured.attributes,
            )

    def _now(self) -> float:
        return 0.0

    def close(self) -> None:
        """Release the destination; nothing to do when disabled."""


class JsonlMetricsRecorder(MetricsRecorder):
    """Append one JSON object per record to a file created with mode ``0600``.

    Each record holds the schema version, a run identifier unique to this
    recorder, a sequence number, the monotonic time ``t`` in seconds since the
    recorder started, the stage, its status, optional ``duration_s``,
    ``session`` and ``round`` and the ``attrs`` object. The first record,
    ``metrics.start``, gives the wall-clock start time and the toolkit version.

    A write failure stops recording; ``close`` then raises ``MetricsError``.
    """

    def __init__(
        self, stream: IO[str], path: Path, clock: Callable[[], float] = time.perf_counter
    ) -> None:
        self._stream: IO[str] | None = stream
        self._path = path
        self._clock = clock
        self._origin = clock()
        self._run = uuid4().hex
        self._sequence = 0
        self._failure: OSError | None = None
        try:
            toolkit = version("silicore-toolkit")
        except PackageNotFoundError:
            toolkit = None
        self.record(
            "metrics.start",
            started_at=datetime.now(UTC).isoformat(timespec="milliseconds"),
            toolkit_version=toolkit,
            pid=os.getpid(),
        )

    @classmethod
    def open(cls, path: Path, clock: Callable[[], float] = time.perf_counter) -> Self:
        """Open ``path`` for appending, creating it with mode ``0600``.

        Raises
        ------
        OSError
            The file cannot be opened for writing.
        """
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        return cls(os.fdopen(fd, "a", encoding="utf-8", buffering=1), path, clock)

    @property
    def enabled(self) -> bool:
        """Whether records are still written."""
        return self._stream is not None and self._failure is None

    @property
    def run_id(self) -> str:
        """Identifier shared by all records of this recorder."""
        return self._run

    def _now(self) -> float:
        return self._clock() - self._origin

    def record(
        self,
        stage: str,
        *,
        duration_s: float | None = None,
        session: str | None = None,
        round_index: int | None = None,
        status: MetricStatus = MetricStatus.OK,
        **attributes: MetricValue,
    ) -> None:
        """Append one record; nothing is written after a failure or ``close``."""
        record = {
            "schema": SCHEMA_VERSION,
            "run": self._run,
            "seq": self._sequence,
            "t": round(self._now(), 6),
            "stage": _stage(stage),
            "status": MetricStatus(status).value,
            "duration_s": None if duration_s is None else round(duration_s, 6),
            "session": session,
            "round": round_index,
            "attrs": _validated(attributes),
        }
        if not self.enabled or self._stream is None:
            return
        try:
            self._stream.write(json.dumps(record, separators=(",", ":")) + "\n")
        except OSError as error:
            self._failure = error
            return
        self._sequence += 1

    def close(self) -> None:
        """Write ``metrics.stop`` and close the file idempotently.

        Raises
        ------
        MetricsError
            A record could not be written or the file could not be closed.
        """
        stream = self._stream
        if stream is None:
            return
        self.record("metrics.stop", records=self._sequence + 1)
        self._stream = None
        try:
            stream.close()
        except OSError as error:
            self._failure = self._failure or error
        if self._failure is not None:
            reason = self._failure.strerror or type(self._failure).__name__
            raise MetricsError(f"metrics were not fully written to {self._path}: {reason}")
