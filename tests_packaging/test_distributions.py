# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Check the independently publishable toolkit and dashboard distributions."""

from email.parser import Parser
import os
from pathlib import Path
import shutil
import subprocess
import sys
from zipfile import ZipFile

from packaging.requirements import Requirement
from packaging.utils import parse_wheel_filename
import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def wheels(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """Build wheels from source distributions, as a package index would."""
    destination = tmp_path_factory.mktemp("distributions")
    for source in (ROOT, ROOT / "dashboard"):
        subprocess.run(
            [
                sys.executable,
                "-m",
                "build",
                "--no-isolation",
                "--outdir",
                str(destination),
                str(source),
            ],
            check=True,
        )
    toolkit = next(destination.glob("silicore_toolkit-*.whl"))
    dashboard = next(destination.glob("silicore_dashboard-*.whl"))
    return toolkit, dashboard


def _metadata(wheel: Path) -> tuple[list[str], list[Requirement], str]:
    with ZipFile(wheel) as archive:
        names = archive.namelist()
        metadata = Parser().parsestr(
            archive.read(
                next(name for name in names if name.endswith(".dist-info/METADATA"))
            ).decode()
        )
        entry_points = archive.read(
            next(name for name in names if name.endswith(".dist-info/entry_points.txt"))
        ).decode()
    return (
        names,
        [Requirement(item) for item in metadata.get_all("Requires-Dist", [])],
        entry_points,
    )


def test_distribution_contents_and_dependencies(wheels: tuple[Path, Path]) -> None:
    toolkit, dashboard = wheels
    core_files, core_dependencies, core_entry_points = _metadata(toolkit)
    dashboard_files, dashboard_dependencies, dashboard_entry_points = _metadata(dashboard)

    assert parse_wheel_filename(toolkit.name)[1] == parse_wheel_filename(dashboard.name)[1]
    assert any(name.startswith("pyGdbToolkit/") for name in core_files)
    assert any(name.startswith("pyGdbServer/") for name in core_files)
    assert not any(
        name.startswith(("silicore_dashboard/", "silicore_analysis/", "silicore_audit/"))
        for name in core_files
    )
    assert "pyGdbServer =" in core_entry_points
    assert "silicore-dashboard =" not in core_entry_points
    assert all(
        any(name.startswith(f"{package}/") for name in dashboard_files)
        for package in ("silicore_dashboard", "silicore_analysis", "silicore_audit")
    )
    assert not any(name.startswith(("pyGdbToolkit/", "pyGdbServer/")) for name in dashboard_files)
    assert any(name.endswith("/skills/stm32/hardware-rules.json") for name in dashboard_files)
    assert "silicore_dashboard/assets/silicore-logo.png" in dashboard_files
    assert "silicore_dashboard/evaluation_report.py" in dashboard_files
    assert any(name.endswith("/skills/audit-report/SKILL.md") for name in dashboard_files)
    assert any(
        name.endswith("/schemas/firmware-analysis-v1.schema.json") for name in dashboard_files
    )
    assert any(name.endswith(".dist-info/licenses/LICENSE") for name in dashboard_files)
    assert "silicore-dashboard =" in dashboard_entry_points

    core_mandatory = {req.name for req in core_dependencies if req.marker is None}
    assert not core_mandatory.intersection(
        {"silicore-dashboard", "angr", "capstone", "triton-library", "pyghidra"}
    )
    core_extra = {
        extra: {
            requirement.name
            for requirement in core_dependencies
            if requirement.marker and requirement.marker.evaluate({"extra": extra})
        }
        for extra in ("dashboard", "ghidra")
    }
    assert "silicore-dashboard" in core_extra["dashboard"]
    assert "silicore-dashboard" in core_extra["ghidra"]
    ghidra = next(
        req for req in core_dependencies if req.marker and req.marker.evaluate({"extra": "ghidra"})
    )
    assert "ghidra" in ghidra.extras
    mandatory = {
        requirement.name for requirement in dashboard_dependencies if requirement.marker is None
    }
    assert {
        "silicore-toolkit",
        "angr",
        "capstone",
        "triton-library",
        "github-copilot-sdk",
        "httpx",
        "truststore",
        "reportlab",
    } <= mandatory
    assert "pyghidra" not in mandatory
    assert any(
        req.name == "pyghidra" and req.marker and req.marker.evaluate({"extra": "ghidra"})
        for req in dashboard_dependencies
    )


def test_base_install_excludes_dashboard_until_requested(
    wheels: tuple[Path, Path], tmp_path: Path
) -> None:
    env = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(env)], check=True)
    python = env / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")

    def install(wheel: Path) -> None:
        subprocess.run(
            [str(python), "-m", "pip", "install", "--no-index", "--no-deps", str(wheel)],
            check=True,
        )

    def check(code: str) -> None:
        subprocess.run([str(python), "-I", "-c", code], cwd=tmp_path, check=True)

    install(wheels[0])
    check(
        "from importlib.util import find_spec; "
        "assert find_spec('pyGdbServer'); assert find_spec('pyGdbToolkit'); "
        "assert find_spec('silicore_dashboard') is None; "
        "assert find_spec('silicore_analysis') is None; assert find_spec('silicore_audit') is None"
    )
    install(wheels[1])
    check(
        "from importlib.util import find_spec; "
        "assert find_spec('silicore_dashboard'); "
        "assert find_spec('silicore_analysis'); assert find_spec('silicore_audit')"
    )


def test_direct_toolkit_build_ignores_old_dashboard_build_files(tmp_path: Path) -> None:
    source = tmp_path / "checkout"
    source.mkdir()
    for filename in ("pyproject.toml", "setup.cfg", "README.md", "LICENSE"):
        shutil.copy2(ROOT / filename, source / filename)
    shutil.copytree(ROOT / "LICENSES", source / "LICENSES")
    for package in ("pyGdbToolkit", "pyGdbServer"):
        shutil.copytree(
            ROOT / "src" / package,
            source / "src" / package,
            ignore=shutil.ignore_patterns("__pycache__"),
        )
    stale = source / "build" / "lib" / "silicore_dashboard"
    stale.mkdir(parents=True)
    (stale / "__init__.py").write_text("", encoding="utf-8")
    destination = tmp_path / "dist"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            "--no-isolation",
            "--wheel",
            "--outdir",
            str(destination),
            str(source),
        ],
        env=os.environ | {"SETUPTOOLS_SCM_PRETEND_VERSION_FOR_SILICORE_TOOLKIT": "1.5.2"},
        check=True,
    )
    files, _, _ = _metadata(next(destination.glob("*.whl")))
    assert not any(name.startswith("silicore_dashboard/") for name in files)


def _stub_wheel(
    directory: Path, name: str, version: str, files: dict[str, str] | None = None
) -> Path:
    normalized = name.replace("-", "_")
    dist_info = f"{normalized}-{version}.dist-info"
    contents = {
        f"{dist_info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\n",
        f"{dist_info}/WHEEL": (
            "Wheel-Version: 1.0\nGenerator: packaging-tests\n"
            "Root-Is-Purelib: true\nTag: py3-none-any\n"
        ),
    }
    contents.update(files or {})
    record = f"{dist_info}/RECORD"
    contents[record] = "".join(f"{path},,\n" for path in (*contents, record))
    wheel = directory / f"{normalized}-{version}-py3-none-any.whl"
    with ZipFile(wheel, "w") as archive:
        for path, content in contents.items():
            archive.writestr(path, content)
    return wheel


@pytest.mark.parametrize("extra", ["dashboard", "ghidra"])
def test_extras_resolve_and_upgrade_legacy_install(
    wheels: tuple[Path, Path], tmp_path: Path, extra: str
) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    for wheel in wheels:
        shutil.copy2(wheel, wheelhouse / wheel.name)
    for name, version in (
        ("lief", "0.17.6"),
        ("requests", "2.32.5"),
        ("rich", "14.0"),
        ("websockets", "15.0"),
        ("PyYAML", "6.0"),
        ("pyelftools", "0.33"),
        ("angr", "10.0"),
        ("capstone", "5.0"),
        ("github-copilot-sdk", "1.0.27"),
        ("httpx", "0.28"),
        ("jsonschema", "4.23"),
        ("protobuf", "7.35.1"),
        ("reportlab", "4.0"),
        ("textual", "1.0"),
        ("triton-library", "1.0.0rc4"),
        ("truststore", "0.10"),
        ("pyghidra", "3.2"),
    ):
        _stub_wheel(wheelhouse, name, version)
    legacy = _stub_wheel(
        wheelhouse,
        "silicore-toolkit",
        "1.5.1",
        {"silicore_dashboard/__init__.py": "# Old dashboard bundled in the toolkit.\n"},
    )
    env = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(env)], check=True)
    python = env / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    subprocess.run(
        [str(python), "-m", "pip", "install", "--no-index", "--no-deps", str(legacy)],
        check=True,
    )
    subprocess.run(
        [
            str(python),
            "-m",
            "pip",
            "install",
            "--no-index",
            "--find-links",
            str(wheelhouse),
            f"{wheelhouse / wheels[0].name}[{extra}]",
        ],
        check=True,
    )
    subprocess.run(
        [
            str(python),
            "-I",
            "-c",
            "from importlib.metadata import distribution, distributions; "
            "from importlib.util import find_spec; "
            "assert find_spec('silicore_dashboard'); assert find_spec('silicore_analysis'); "
            "assert find_spec('silicore_audit'); "
            "assert distribution('silicore-dashboard').locate_file('silicore_dashboard/app.py').is_file(); "
            f"assert {'True' if extra == 'ghidra' else 'False'} == "
            "any(d.name == 'pyghidra' for d in distributions())",
        ],
        cwd=tmp_path,
        check=True,
    )
