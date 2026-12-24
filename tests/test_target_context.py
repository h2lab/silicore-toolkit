# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""The GDB-side target context reuses session knowledge and never probes the target."""

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import gdb
import pytest

from pyGdbToolkit.arch import Architecture, ProbeResult, TargetDescription
from pyGdbToolkit.arch.arm.cortex_m import decode_cpuid
from pyGdbToolkit.arch.memmap import MemoryRegion, TargetFingerprint
from pyGdbToolkit.cmd_svd import SvdSessionState
from pyGdbToolkit.memmap import MemoryMapReport
from pyGdbToolkit.ocd.base import CoreInfo
from pyGdbToolkit.session import ToolkitSession
from pyGdbToolkit.target_context import collect_target_context
from pyGdbToolkit.target_memory import TargetMemoryReader


class NoProbeSession(ToolkitSession):
    """Fail the test if collecting the context triggers a target probe."""

    def probe(self) -> ProbeResult:
        """Reject any new identification."""
        raise AssertionError("collecting the target context must not probe the target")


def _core() -> CoreInfo:
    return CoreInfo(1, "rp2350.cm1", True, "localhost:3333")


def _failing_core() -> CoreInfo:
    raise gdb.GdbError("no debug server")


def test_empty_session_explains_every_missing_fact() -> None:
    """Nothing is guessed: each unknown fact has a source and an actionable reason."""
    session = NoProbeSession()

    context = collect_target_context(session, _failing_core, lambda: "armv8-m.main")

    assert context["architecture"] == {
        "value": "armv8-m.main",
        "source": "gdb",
        "unavailable_reason": None,
    }
    for name in ("mcu", "svd_device", "revision", "core", "svd_file"):
        assert context[name]["value"] is None
        assert context[name]["unavailable_reason"]
    assert "lscpu" in context["revision"]["unavailable_reason"]
    assert context["core_model"]["value"] is None
    assert context["core_model"]["unavailable_reason"]
    assert context["memory_map"]["regions"] == []
    assert "memmap discover" in context["memory_map"]["unavailable_reason"]
    json.dumps(context)


def test_established_session_state_is_reported_with_provenance(tmp_path: Path) -> None:
    """Probe, confirmed discovery, SVD and core are reused as they are."""
    session = NoProbeSession()
    session._probe = ProbeResult.detected(
        TargetDescription(Architecture.ARM, "Cortex-M", "Cortex-M33", "r1p0")
    )
    discovery_context = {"architecture": "arm", "thread": 1}
    report = MemoryMapReport(
        "arm",
        dict(discovery_context),
        [MemoryRegion(0x20000000, 0x20082000, "ram", "gdb-server", "SRAM", True, "rw")],
        fingerprint=TargetFingerprint(
            "Raspberry Pi", "RP2350", "arm", "hardware-confirmed", ("ROM table",)
        ),
    )
    assert session.publish_discovery(report, lambda: dict(discovery_context))
    svd = session.state(SvdSessionState)
    svd.device = SimpleNamespace(name="RP2350")  # type: ignore[assignment]
    svd.svd_path = tmp_path / "rp2350.svd"

    context = collect_target_context(session, _core, lambda: pytest.fail("GDB not needed"))

    assert context["mcu"]["value"] == "Raspberry Pi RP2350"
    assert context["mcu"]["source"] == "toolkit-discovery"
    assert context["svd_device"]["value"] == "RP2350"
    assert context["revision"] == {
        "value": "r1p0",
        "source": "architecture-probe",
        "unavailable_reason": None,
    }
    assert context["architecture"]["value"] == "arm"
    assert context["core"] == {
        "value": "rp2350.cm1 (id 1)",
        "source": "debug-server",
        "unavailable_reason": None,
    }
    assert context["memory_map"] == {
        "regions": [
            {
                "start": 0x20000000,
                "end": 0x20082000,
                "kind": "ram",
                "source": "gdb-server",
                "name": "SRAM",
                "protection": "rw",
            }
        ],
        "source": "toolkit-discovery",
        "unavailable_reason": None,
    }
    assert context["svd_file"]["value"] == str(tmp_path / "rp2350.svd")
    json.dumps(context)


def test_svd_file_digest_describes_file_at_capture_and_missing_files(tmp_path: Path) -> None:
    session = NoProbeSession()
    svd = session.state(SvdSessionState)
    svd.svd_path = tmp_path / "device.svd"
    svd.svd_path.write_bytes(b"first")
    context = collect_target_context(session, _core, lambda: "arm")
    assert context["svd_file_sha256"]["value"] == hashlib.sha256(b"first").hexdigest()
    assert context["svd_file_sha256"]["source"] == "svd-file-at-capture"
    svd.svd_path.write_bytes(b"second")
    context = collect_target_context(session, _core, lambda: "arm")
    assert context["svd_file_sha256"]["value"] == hashlib.sha256(b"second").hexdigest()
    svd.svd_path.unlink()
    context = collect_target_context(session, _core, lambda: "arm")
    assert context["svd_file_sha256"]["value"] is None
    assert "cannot read" in context["svd_file_sha256"]["unavailable_reason"]


def test_unknown_revision_and_unreachable_core_fall_back_explicitly() -> None:
    """A placeholder revision is not a fact; the probed core name replaces a lost server."""
    session = NoProbeSession()
    session._probe = ProbeResult.detected(
        TargetDescription(Architecture.RISCV, "RISC-V", "RV32IM", "unknown")
    )

    context = collect_target_context(session, _failing_core, lambda: "unused")

    assert context["revision"]["value"] is None
    assert context["revision"]["unavailable_reason"] == "no revision reported"
    assert context["core"]["value"] == "RV32IM"
    assert context["core"]["source"] == "architecture-probe"


def test_failed_probe_reason_is_preserved() -> None:
    """An earlier unsuccessful identification explains the missing revision."""
    session = NoProbeSession()
    session._probe = ProbeResult.unavailable("CPUID unreadable", access_error=True)

    def no_architecture() -> str:
        raise gdb.error("no inferior")

    context = collect_target_context(session, _core, no_architecture)

    assert context["revision"]["unavailable_reason"] == "CPUID unreadable"
    assert context["architecture"]["value"] is None
    assert "no inferior" in context["architecture"]["unavailable_reason"]


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("The target endianness is set automatically (currently little endian).\n", "little"),
        ("The target endianness is set automatically (currently big endian).\n", "big"),
        ("The target is set to little endian.\n", "little"),
        ("The target is set to big endian.\n", "big"),
    ],
)
def test_gdb_byte_order_is_reported_without_target_reads(
    output: str, expected: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def execute(command: str, *, to_string: bool) -> str:
        assert command == "show endian" and to_string
        return output

    monkeypatch.setattr(gdb, "execute", execute, raising=False)
    context = collect_target_context(NoProbeSession(), _core, lambda: "arm")
    assert context["gdb_byte_order"] == {
        "value": expected,
        "source": "gdb",
        "unavailable_reason": None,
    }


@pytest.mark.parametrize("output", ["unknown", "currently little endian but big endian", ""])
def test_unrecognized_gdb_byte_order_is_unavailable(
    output: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gdb, "execute", lambda command, to_string: output, raising=False)
    fact = collect_target_context(NoProbeSession(), _core, lambda: "arm")["gdb_byte_order"]
    assert fact["value"] is None
    assert "unrecognized" in fact["unavailable_reason"]


def test_gdb_byte_order_error_is_unavailable() -> None:
    def unavailable() -> str:
        raise gdb.error("no target")

    fact = collect_target_context(NoProbeSession(), _core, lambda: "arm", unavailable)[
        "gdb_byte_order"
    ]
    assert fact["value"] is None
    assert "no target" in fact["unavailable_reason"]


def test_cpuid_is_reused_only_for_the_probe_access_context(monkeypatch: pytest.MonkeyPatch) -> None:
    """Expose the cached value without target reads, and reject a changed GDB context."""
    access = {"inferior": 1, "thread": 1}
    inferior = object()
    monkeypatch.setattr("pyGdbToolkit.session.gdb_memory_context", lambda: dict(access))
    monkeypatch.setattr(gdb, "selected_inferior", lambda: inferior)
    session = ToolkitSession()
    session._memory = TargetMemoryReader(inferior)  # type: ignore[arg-type]
    session._architecture_registry = SimpleNamespace(  # type: ignore[assignment]
        probe=lambda reader: ProbeResult.detected(decode_cpuid(0x410FC240))
    )
    session.probe()
    session._architecture_registry.probe = lambda reader: pytest.fail("unexpected target probe")

    context = collect_target_context(session, _core, lambda: "unused")
    assert context["cpuid"] == {
        "value": "0x410FC240",
        "source": "architecture-probe",
        "unavailable_reason": None,
    }
    assert context["core_model"] == {
        "value": "Cortex-M4",
        "source": "architecture-probe",
        "unavailable_reason": None,
    }

    access["thread"] = 2
    changed = collect_target_context(session, _core, lambda: "unused")
    assert changed["cpuid"]["value"] is None
    assert "changed" in changed["cpuid"]["unavailable_reason"]
    assert changed["core_model"]["value"] is None
    assert "changed" in changed["core_model"]["unavailable_reason"]

    access["thread"] = 1
    assert collect_target_context(session, _core, lambda: "unused")["cpuid"]["value"] is None
    assert collect_target_context(session, _core, lambda: "unused")["core_model"]["value"] is None

    session.invalidate()
    invalidated = collect_target_context(session, _core, lambda: "arm")
    assert invalidated["cpuid"]["value"] is None
    assert "invalidated" in invalidated["cpuid"]["unavailable_reason"]
    assert invalidated["core_model"]["value"] is None


def test_unknown_probe_core_is_explicitly_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    inferior = object()
    monkeypatch.setattr("pyGdbToolkit.session.gdb_memory_context", lambda: {"inferior": 1})
    monkeypatch.setattr(gdb, "selected_inferior", lambda: inferior)
    session = ToolkitSession()
    session._memory = TargetMemoryReader(inferior)  # type: ignore[arg-type]
    session._architecture_registry = SimpleNamespace(  # type: ignore[assignment]
        probe=lambda reader: ProbeResult.detected(decode_cpuid(0x410F0000))
    )
    session.probe()
    model = collect_target_context(session, _core, lambda: "unused")["core_model"]
    assert model["value"] is None
    assert "not identified" in model["unavailable_reason"]


def test_core_model_is_not_specific_to_arm(monkeypatch: pytest.MonkeyPatch) -> None:
    inferior = object()
    monkeypatch.setattr("pyGdbToolkit.session.gdb_memory_context", lambda: {"inferior": 1})
    monkeypatch.setattr(gdb, "selected_inferior", lambda: inferior)
    session = ToolkitSession()
    session._memory = TargetMemoryReader(inferior)  # type: ignore[arg-type]
    target = TargetDescription(Architecture.RISCV, "RISC-V", "RV32IM", "r1")
    session._architecture_registry = SimpleNamespace(  # type: ignore[assignment]
        probe=lambda reader: ProbeResult.detected(target)
    )
    session.probe()
    model = collect_target_context(session, _core, lambda: "unused")["core_model"]
    assert model == {"value": "RV32IM", "source": "architecture-probe", "unavailable_reason": None}


def test_cpuid_is_unavailable_if_context_changes_during_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A probe cannot be attributed to a context if selection changes while it runs."""
    contexts = iter(({"thread": 1}, {"thread": 2}))
    inferior = object()
    monkeypatch.setattr("pyGdbToolkit.session.gdb_memory_context", lambda: next(contexts))
    monkeypatch.setattr(gdb, "selected_inferior", lambda: inferior)
    session = ToolkitSession()
    session._memory = TargetMemoryReader(inferior)  # type: ignore[arg-type]
    session._architecture_registry = SimpleNamespace(  # type: ignore[assignment]
        probe=lambda reader: ProbeResult.detected(decode_cpuid(0x410FC240))
    )
    session.probe()
    context = collect_target_context(session, _core, lambda: "unused")
    assert context["cpuid"]["value"] is None
    assert "changed during probe" in context["cpuid"]["unavailable_reason"]


def test_cpuid_is_unavailable_for_reader_bound_to_another_inferior(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stable selected context cannot validate a probe of another inferior."""
    monkeypatch.setattr("pyGdbToolkit.session.gdb_memory_context", lambda: {"inferior": 2})
    monkeypatch.setattr(gdb, "selected_inferior", object)
    session = ToolkitSession()
    session._memory = TargetMemoryReader(object())  # type: ignore[arg-type]
    session._architecture_registry = SimpleNamespace(  # type: ignore[assignment]
        probe=lambda reader: ProbeResult.detected(decode_cpuid(0x410FC240))
    )
    session.probe()
    context = collect_target_context(session, _core, lambda: "unused")
    assert context["cpuid"]["value"] is None
    assert "not bound to selected inferior" in context["cpuid"]["unavailable_reason"]
