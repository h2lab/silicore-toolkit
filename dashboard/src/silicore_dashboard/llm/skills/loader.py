# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Bounded, opt-in access to local skill instructions and references."""

from pathlib import Path
from importlib.metadata import PackageNotFoundError, distribution
import json
import re
from typing import Literal
from urllib.parse import urlsplit
from urllib.request import url2pathname

import yaml

from silicore_analysis import HardwareRecognitionRule, HardwareRuleSet

from ..contracts import JsonObject, JsonValue
from ..sources import SourceBrowser, SourceError

_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_RULE_ID = re.compile(r"[a-z][a-z0-9-]{0,63}")
_NAME_TEMPLATE = re.compile(r"[a-z][a-z0-9_]*\{peripheral_lower\}[a-z0-9_]*\Z")
_REFERENCE = re.compile(r"references/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\.md")
_MAX_MANIFEST_BYTES = 16 * 1024
_MAX_HARDWARE_RULES_BYTES = 128 * 1024
_SUMMARY_SKILLS = 3
_SUMMARY_DESCRIPTION_CHARS = 200


class SkillError(ValueError):
    """A skill operation is invalid or its local content cannot be read."""


def bundled_skills_directory() -> Path:
    """Return the installation's shared skill directory."""
    try:
        package = distribution("silicore-dashboard")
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
    if len(roots) == 1:
        return roots.pop()
    if not roots:
        try:
            metadata = package.read_text("direct_url.json")
            source = json.loads(metadata) if metadata is not None else None
            info = source.get("dir_info") if isinstance(source, dict) else None
            url = source.get("url") if isinstance(source, dict) else None
            if isinstance(info, dict) and info.get("editable") is True and isinstance(url, str):
                parsed = urlsplit(url)
                if (
                    parsed.scheme == "file"
                    and parsed.netloc in ("", "localhost")
                    and not parsed.query
                    and not parsed.fragment
                ):
                    root = Path(url2pathname(parsed.path)).resolve(strict=True)
                    module = root / "src/silicore_dashboard/llm/skills/loader.py"
                    skills = root / "skills"
                    if module.resolve(strict=True) == Path(__file__).resolve() and skills.is_dir():
                        return skills
        except (OSError, RuntimeError, UnicodeError, ValueError) as error:
            raise SkillError(f"cannot resolve editable skill data: {error}") from error
    raise SkillError("installed skill data is unavailable; specify a skills directory")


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

    def hardware_rules(self, skill: str) -> HardwareRuleSet:
        """Load a bounded, declarative hardware rule set from an enabled skill."""
        if _NAME.fullmatch(skill) is None:
            raise SkillError("skill must be a lowercase skill identifier")
        self._manifest(skill)
        try:
            data = self._source.read_bytes(f"{skill}/hardware-rules.json")
        except SourceError as error:
            raise SkillError(f"cannot read hardware rules: {error}") from error
        if len(data) > _MAX_HARDWARE_RULES_BYTES:
            raise SkillError("hardware rules exceed 131072 bytes")
        try:
            document = json.loads(data)
        except (UnicodeError, json.JSONDecodeError) as error:
            raise SkillError("hardware rules must be valid UTF-8 JSON") from error
        return parse_hardware_rules(document, skill)

    def available_hardware_rules(self) -> tuple[HardwareRuleSet, ...]:
        """Discover rule sets only from validated skills in the selected directory."""
        try:
            listing = self._source.execute(
                "glob", {"path": ".", "pattern": "*/hardware-rules.json"}
            )
        except SourceError as error:
            raise SkillError(f"cannot list hardware rules: {error}") from error
        matches = listing.get("matches")
        truncated = listing.get("truncated")
        if not isinstance(matches, list) or not isinstance(truncated, bool) or truncated:
            raise SkillError("hardware rule discovery returned an incomplete listing")
        skill_names: list[str] = []
        for match in matches:
            path = match.get("path") if isinstance(match, dict) else None
            if not isinstance(path, str):
                raise SkillError("hardware rule listing is invalid")
            directory, separator, filename = path.partition("/")
            if (
                not separator
                or filename != "hardware-rules.json"
                or _NAME.fullmatch(directory) is None
            ):
                raise SkillError("hardware rule listing contains an invalid path")
            skill_names.append(directory)
        return tuple(self.hardware_rules(skill) for skill in sorted(set(skill_names)))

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


def parse_hardware_rules(document: object, skill: str) -> HardwareRuleSet:
    """Validate a saved declarative hardware rule set."""
    if (
        _NAME.fullmatch(skill) is None
        or not isinstance(document, dict)
        or set(document)
        != {
            "schema_version",
            "skill_id",
            "device_patterns",
            "rules",
        }
    ):
        raise SkillError("hardware rules have an invalid top-level schema")
    if (
        isinstance(document["schema_version"], bool)
        or not isinstance(document["schema_version"], int)
        or document["schema_version"] != 1
        or document["skill_id"] != skill
    ):
        raise SkillError("hardware rule version or skill identifier is invalid")
    device_patterns = _rule_patterns(document["device_patterns"], "device_patterns")
    rules_value = document["rules"]
    if not isinstance(rules_value, list) or not rules_value:
        raise SkillError("hardware rules must contain at least one rule")
    rules = tuple(_hardware_rule(value, index) for index, value in enumerate(rules_value))
    if len({rule.rule_id for rule in rules}) != len(rules):
        raise SkillError("hardware rule identifiers must be unique")
    return HardwareRuleSet(skill, device_patterns, rules)


def _rule_patterns(value: object, path: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise SkillError(f"{path} must be a non-empty array")
    patterns: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item or len(item) > 128:
            raise SkillError(f"{path} entries must be non-empty patterns of at most 128 characters")
        patterns.append(item)
    return tuple(patterns)


def _hardware_rule(value: object, index: int) -> HardwareRecognitionRule:
    path = f"rules[{index}]"
    keys = {
        "id",
        "peripheral_patterns",
        "required_register_groups",
        "required_operation",
        "minimum_accesses",
        "name_template",
        "role",
    }
    if not isinstance(value, dict) or set(value) != keys:
        raise SkillError(f"{path} has an invalid schema")
    rule_id = value["id"]
    if not isinstance(rule_id, str) or _RULE_ID.fullmatch(rule_id) is None:
        raise SkillError(f"{path}.id is invalid")
    peripheral_patterns = _rule_patterns(
        value["peripheral_patterns"], f"{path}.peripheral_patterns"
    )
    groups_value = value["required_register_groups"]
    if not isinstance(groups_value, list) or not groups_value:
        raise SkillError(f"{path}.required_register_groups must be a non-empty array")
    groups = tuple(
        _rule_patterns(group, f"{path}.required_register_groups[{group_index}]")
        for group_index, group in enumerate(groups_value)
    )
    operation = value["required_operation"]
    parsed_operation: Literal["read", "write", "read_write"] | None
    if operation is None:
        parsed_operation = None
    elif operation == "read":
        parsed_operation = "read"
    elif operation == "write":
        parsed_operation = "write"
    elif operation == "read_write":
        parsed_operation = "read_write"
    else:
        raise SkillError(f"{path}.required_operation is invalid")
    minimum_accesses = value["minimum_accesses"]
    if (
        isinstance(minimum_accesses, bool)
        or not isinstance(minimum_accesses, int)
        or not 1 <= minimum_accesses <= 64
    ):
        raise SkillError(f"{path}.minimum_accesses must be an integer from 1 to 64")
    name_template = value["name_template"]
    if not isinstance(name_template, str) or _NAME_TEMPLATE.fullmatch(name_template) is None:
        raise SkillError(f"{path}.name_template must contain the peripheral_lower placeholder")
    role = value["role"]
    if not isinstance(role, str) or not role.strip() or len(role) > 256:
        raise SkillError(f"{path}.role must contain 1-256 characters")
    return HardwareRecognitionRule(
        rule_id,
        peripheral_patterns,
        groups,
        parsed_operation,
        minimum_accesses,
        name_template,
        role.strip(),
    )
