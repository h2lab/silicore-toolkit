# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Render one release assessment to a new private JSON or PDF file."""

from importlib import import_module
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from xml.sax.saxutils import escape

from .model import AuditProject


def _pdf(path: Path, report: dict[str, object]) -> None:
    try:
        layout = import_module("reportlab.platypus")
        styles = import_module("reportlab.lib.styles").getSampleStyleSheet()
    except ModuleNotFoundError as error:
        raise ValueError(
            "PDF export requires the reportlab dependency of silicore-dashboard"
        ) from error
    story = []

    def line(value: object, style: str = "BodyText") -> None:
        story.append(layout.Paragraph(escape(str(value)), styles[style]))

    line(f"{report['product']} - {report['version']}", "Title")
    line(f"Product assurance | Revision {report['revision']}", "Heading2")
    line(report["method"])
    for section in (
        "executive_summary",
        "coverage",
        "findings",
        "security_findings",
        "requirements",
        "assessments",
        "history",
    ):
        title = "Compliance gaps" if section == "findings" else section.replace("_", " ").title()
        line(title, "Heading2")
        items = report[section]
        if isinstance(items, dict):
            for key, count in items.items():
                line(f"{key.replace('_', ' ')}: {count}")
        elif isinstance(items, list):
            if not items:
                line("None recorded")
            for index, item in enumerate(items, 1):
                label = item.get("requirement", item.get("key", item.get("at")))
                line(f"{item.get('id', index)}. {label}", "Heading3")
                for key, value in item.items():
                    if key not in {"id", "requirement", "key", "at"} and value is not None:
                        text = (
                            value
                            if isinstance(value, str)
                            else json.dumps(value, ensure_ascii=False)
                        )
                        line(f"{key}: {text}")
    layout.SimpleDocTemplate(str(path)).build(story)


def export(path: Path, project: AuditProject) -> None:
    """Publish a complete report atomically without replacing another file."""
    report = project.report()
    with NamedTemporaryFile(dir=path.parent, delete_on_close=False) as output:
        temp = Path(output.name)
        if path.suffix.lower() == ".json":
            output.write((json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode())
            output.close()
        elif path.suffix.lower() == ".pdf":
            output.close()
            _pdf(temp, report)
        else:
            raise ValueError("choose a .json or .pdf report")
        os.link(temp, path)
