# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded, opt-in access to local skill instructions and references."""

from pathlib import Path
from importlib.metadata import PackageNotFoundError, distribution
import re

import yaml

from ..contracts import JsonObject, JsonValue
from ..sources import SourceBrowser, SourceError

_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_REFERENCE = re.compile(r"references/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\.md")
_MAX_MANIFEST_BYTES = 16 * 1024
_SUMMARY_SKILLS = 3
_SUMMARY_DESCRIPTION_CHARS = 200


class SkillError(ValueError):
    """A skill operation is invalid or its local content cannot be read."""


def bundled_skills_directory() -> Path:
    """Return the installation's shared skill directory."""
    try:
        package = distribution("silicore-toolkit")
    except PackageNotFoundError as error:
        raise SkillError(
            "installed skill data is unavailable; specify a skills directory"
        ) from error
    roots: set[Path] = set()
    for file in package.files or ():
        parts = file.parts
        if (
            len(parts) >= 5
            and parts[-5:-2] == ("share", "silicore-toolkit", "skills")
            and parts[-1] == "SKILL.md"
        ):
            roots.add(Path(str(package.locate_file(file))).parent.parent.resolve())
    if len(roots) != 1:
        raise SkillError("installed skill data is unavailable; specify a skills directory")
    return roots.pop()


def validate_skill_arguments(name: str, arguments: JsonObject) -> None:
    """Reject paths and identifiers outside the declared skill layout."""
    if name != "skill_list":
        skill = arguments.get("skill")
        if not isinstance(skill, str) or _NAME.fullmatch(skill) is None:
            raise SkillError("skill must be a lowercase skill identifier")
    if name == "skill_reference":
        reference = arguments.get("reference")
        if not isinstance(reference, str) or _REFERENCE.fullmatch(reference) is None:
            raise SkillError("reference must be a Markdown file in references/")


class SkillBrowser:
    """Read only explicitly enabled skill files without following symbolic links."""

    def __init__(self, root: Path) -> None:
        """Bind the selected local directory for one conversation."""
        try:
            self._source = SourceBrowser(root.expanduser().absolute(), nofollow_ancestors=True)
        except SourceError as error:
            raise SkillError(f"cannot open skill directory: {error}") from error

    def _manifest(self, skill: str) -> JsonObject:
        try:
            data = self._source.read_bytes(f"{skill}/SKILL.md")
        except SourceError as error:
            raise SkillError(f"cannot read skill manifest: {error}") from error
        if len(data) > _MAX_MANIFEST_BYTES:
            raise SkillError("skill manifest exceeds 16384 bytes")
        try:
            text = data.decode("utf-8").replace("\r\n", "\n")
        except UnicodeDecodeError as error:
            raise SkillError("skill manifest must be UTF-8") from error
        if "\0" in text or not text.startswith("---\n"):
            raise SkillError("skill manifest must have YAML front matter")
        front, separator, _body = text[4:].partition("\n---\n")
        if not separator:
            raise SkillError("skill manifest has incomplete YAML front matter")
        try:
            metadata = yaml.safe_load(front)
        except yaml.YAMLError as error:
            raise SkillError("skill manifest has invalid YAML front matter") from error
        if not isinstance(metadata, dict) or metadata.get("name") != skill:
            raise SkillError("skill manifest name must match its directory")
        description = metadata.get("description")
        if not isinstance(description, str) or not description.strip() or len(description) > 768:
            raise SkillError("skill description must contain 1-768 characters")
        return {"name": skill, "description": " ".join(description.split())}

    def summary(self) -> JsonObject:
        """Return a short initial catalogue; full metadata remains available through skill_list."""
        listing = self.execute("skill_list", {"offset": 0, "limit": _SUMMARY_SKILLS})
        items = listing["skills"]
        if not isinstance(items, list):
            raise SkillError("invalid skill directory listing")
        summaries: list[JsonValue] = []
        for item in items:
            if not isinstance(item, dict):
                raise SkillError("invalid skill metadata")
            name, description = item.get("name"), item.get("description")
            if not isinstance(name, str) or not isinstance(description, str):
                raise SkillError("invalid skill metadata")
            summaries.append(
                {
                    "name": name,
                    "description": description[:_SUMMARY_DESCRIPTION_CHARS].rstrip(),
                    "description_truncated": len(description) > _SUMMARY_DESCRIPTION_CHARS,
                }
            )
        return {
            "skills": summaries,
            "has_more": listing["has_more"],
            "scan_truncated": listing["scan_truncated"],
        }

    def execute(self, name: str, arguments: JsonObject) -> JsonObject:
        """Return bounded skill metadata or a paginated UTF-8 file."""
        validate_skill_arguments(name, arguments)
        try:
            if name == "skill_list":
                listing = self._source.execute("glob", {"path": ".", "pattern": "*/SKILL.md"})
                matches = listing["matches"]
                if not isinstance(matches, list):
                    raise SkillError("invalid skill directory listing")
                names: list[str] = []
                for match in matches:
                    if not isinstance(match, dict):
                        raise SkillError("invalid skill directory listing")
                    path = match.get("path")
                    if not isinstance(path, str):
                        raise SkillError("invalid skill directory listing")
                    skill = path.split("/", 1)[0]
                    if _NAME.fullmatch(skill) is None:
                        raise SkillError("invalid skill directory name")
                    names.append(skill)
                names.sort()
                offset, limit = arguments["offset"], arguments["limit"]
                if not isinstance(offset, int) or not isinstance(limit, int):
                    raise SkillError("skill listing requires integer pagination")
                return {
                    "skills": [self._manifest(skill) for skill in names[offset : offset + limit]],
                    "offset": offset,
                    "has_more": offset + limit < len(names),
                    "scan_truncated": listing["truncated"],
                }
            requested = arguments["skill"]
            if not isinstance(requested, str):
                raise SkillError("skill must be a string")
            self._manifest(requested)
            if name == "skill_load":
                path = f"{requested}/SKILL.md"
            elif name == "skill_reference":
                path = f"{requested}/{arguments['reference']}"
            else:
                raise SkillError("unknown skill operation")
            return self._source.execute(
                "read", {"path": path, "offset": arguments["offset"], "limit": arguments["limit"]}
            )
        except SourceError as error:
            raise SkillError(f"skill access failed: {error}") from error
