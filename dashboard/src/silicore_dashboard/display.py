# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Literal, hierarchical rendering of structured dashboard data."""

import json


def printable(text: str) -> str:
    """Replace control and format characters that could affect the terminal.

    Parameters
    ----------
    text : str
        Untrusted text to display on a single line.

    Returns
    -------
    str
        Text with unsafe characters replaced.
    """
    return "".join(
        character if character == "\t" or character.isprintable() else "\ufffd"
        for character in text
    )


def parse_structured_text(text: str) -> object:
    """Parse complete JSON objects and arrays; preserve other text literally.

    Parameters
    ----------
    text : str
        Possible serialized JSON.

    Returns
    -------
    object
        The parsed object or array, or the original text.
    """
    if not text.lstrip().startswith(("{", "[")):
        return text
    try:
        value: object = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return text
    return value if isinstance(value, (dict, list)) else text


def format_structure(value: object, *, indent: str = "") -> str:
    """Format mappings and lists as literal, indented key-value text.

    Parameters
    ----------
    value : object
        Structured data or a scalar value.
    indent : str
        Prefix to apply to every line.

    Returns
    -------
    str
        A hierarchical, terminal-safe representation.
    """
    lines: list[str] = []
    bullet = object()
    pending: list[tuple[object, str, str | None]] = [(value, indent, None)]
    while pending:
        item, prefix, label = pending.pop()
        if item is bullet:
            lines.append(f"{prefix}-")
            continue
        if isinstance(item, dict):
            if label is not None:
                lines.append(f"{prefix}{label}:")
                prefix += "  "
            if not item:
                lines.append(f"{prefix}(empty object)")
            for key, nested in reversed(list(item.items())):
                pending.append((nested, prefix, printable(str(key))))
        elif isinstance(item, (list, tuple)):
            if label is not None:
                lines.append(f"{prefix}{label}:")
                prefix += "  "
            if not item:
                lines.append(f"{prefix}(empty list)")
            for nested in reversed(item):
                if isinstance(nested, (dict, list, tuple)):
                    pending.append((nested, prefix + "  ", None))
                    pending.append((bullet, prefix, None))
                else:
                    pending.append((nested, prefix, "-"))
        else:
            if item is None:
                text = "null"
            elif isinstance(item, bool):
                text = "true" if item else "false"
            elif isinstance(item, str) and not item:
                text = '""'
            else:
                text = str(item)
            parts = text.split("\n")
            separator = " " if label == "-" else ": " if label is not None else ""
            lines.append(f"{prefix}{label or ''}{separator}{printable(parts[0])}")
            lines.extend(f"{prefix}  {printable(part)}" for part in parts[1:])

    return "\n".join(lines)
