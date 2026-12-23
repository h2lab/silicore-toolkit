# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Provider-independent, bounded access to explicitly enabled skills."""

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from silicore_analysis import (
    FirmwareAnalysis,
    FirmwareHardwareProfile,
    FunctionAnalysis,
    FunctionHardwareProfile,
    MmioAccess,
    PeripheralActivityProfile,
    ProgramInfo,
    profile_hardware_functions,
)
from silicore_dashboard.llm.approval import ApprovalRequest, ApprovalResponse
from silicore_dashboard.llm.confidentiality import Redactor
from silicore_dashboard.llm.contracts import ToolCall
from silicore_dashboard.llm.gateway import GatewayError, ToolGateway
from silicore_dashboard.llm.instructions import agent_instructions
from silicore_dashboard.llm.policy import ProtectionPolicy
from silicore_dashboard.llm.provider import ToolResults
from silicore_dashboard.llm.skills import SkillBrowser, SkillError
import silicore_dashboard.llm.skills.loader as skills_loader
from silicore_dashboard.llm.tools import ToolCatalogue, ToolValidationError
from rpc_fakes import FakeRpcServer
from test_llm_agent_cli import Recorder, TrackedProvider, _answer, _calls, _controller, _responses
from test_llm_gateway import RecordingRequester, _context, _mi_result, _plan


def _fixture(root: Path) -> None:
    directory = root / "arm-cortex-m"
    (directory / "references").mkdir(parents=True)
    (directory / "SKILL.md").write_text(
        "---\nname: arm-cortex-m\ndescription: ARM Cortex-M reference\n---\n"
        "# Instructions\nRead references/01-test.md.\n",
        encoding="utf-8",
    )
    (directory / "references" / "01-test.md").write_text("# Target\none\ntwo\n", encoding="utf-8")


def _call(browser: SkillBrowser, name: str, **arguments: Any) -> dict[str, Any]:
    call = ToolCatalogue(include_skills=True).prepare(ToolCall("id", name, arguments))
    return browser.execute(name, json.loads(call.params_json))


def test_bundled_skills_use_editable_install_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "source with spaces"
    loader = root / "src/silicore_dashboard/llm/skills/loader.py"
    loader.parent.mkdir(parents=True)
    loader.touch()
    _fixture(root / "skills")
    metadata = json.dumps({"url": root.as_uri(), "dir_info": {"editable": True}})
    package = type(
        "EditableDistribution", (), {"files": (), "read_text": lambda self, _: metadata}
    )()
    monkeypatch.setattr(skills_loader, "distribution", lambda _: package)
    monkeypatch.setattr(skills_loader, "__file__", str(loader))

    directory = skills_loader.bundled_skills_directory()
    assert directory == root / "skills"
    assert (
        SkillBrowser(directory).execute("skill_list", {"offset": 0, "limit": 10})["skills"][0][
            "name"
        ]
        == "arm-cortex-m"
    )


@pytest.mark.parametrize("editable", [False, True])
def test_bundled_skills_reject_untrusted_or_noneditable_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, editable: bool
) -> None:
    metadata = json.dumps({"url": tmp_path.as_uri(), "dir_info": {"editable": editable}})
    package = type(
        "UntrustedDistribution", (), {"files": (), "read_text": lambda self, _: metadata}
    )()
    monkeypatch.setattr(skills_loader, "distribution", lambda _: package)
    with pytest.raises(SkillError, match="skill data"):
        skills_loader.bundled_skills_directory()


def test_list_load_and_reference_are_progressive_and_paginated(tmp_path: Path) -> None:
    _fixture(tmp_path)
    browser = SkillBrowser(tmp_path)
    listing = _call(browser, "skill_list")
    assert listing["skills"] == [{"name": "arm-cortex-m", "description": "ARM Cortex-M reference"}]
    assert "Instructions" not in json.dumps(listing)
    loaded = _call(browser, "skill_load", skill="arm-cortex-m")
    assert "Read references/01-test.md." in loaded["content"]
    reference = _call(
        browser,
        "skill_reference",
        skill="arm-cortex-m",
        reference="references/01-test.md",
        offset=2,
        limit=1,
    )
    assert reference["content"] == "2: one"
    assert reference["truncated"] is True


def test_initial_summary_bounds_descriptions_and_reports_more_skills(tmp_path: Path) -> None:
    for index in range(4):
        directory = tmp_path / f"skill-{index}"
        directory.mkdir()
        (directory / "SKILL.md").write_text(
            f"---\nname: skill-{index}\ndescription: {'x' * 300}\n---\nsecret body\n",
            encoding="utf-8",
        )
    summary = SkillBrowser(tmp_path).summary()
    items = summary["skills"]
    assert isinstance(items, list) and len(items) == 3
    assert all(len(item["description"]) == 200 and item["description_truncated"] for item in items)
    assert summary["has_more"] is True and summary["scan_truncated"] is False
    assert "secret body" not in json.dumps(summary)


def test_initial_catalogue_is_masked_before_provider_disclosure(tmp_path: Path) -> None:
    _fixture(tmp_path)
    manifest = tmp_path / "arm-cortex-m" / "SKILL.md"
    manifest.write_text(
        "---\nname: arm-cortex-m\ndescription: private-marker\n---\nbody\n",
        encoding="utf-8",
    )

    async def exercise() -> None:
        provider = TrackedProvider(_answer("Done."))
        recorder = Recorder()
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(
                server,
                provider,
                recorder,
                skills_directory=tmp_path,
                redactor=Redactor.with_patterns(["private-marker"], defaults=False),
            )
            try:
                await controller.submit("Inspect")
                audit = provider.sessions[0].audit
                assert audit is not None
                assert "private-marker" not in json.dumps(audit)
                assert "[REDACTED:custom-1]" in json.dumps(audit)
            finally:
                await controller.close()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        ("skill_load", {"skill": "../other"}),
        ("skill_load", {"skill": "ARM"}),
        ("skill_reference", {"skill": "arm-cortex-m", "reference": "../SKILL.md"}),
        ("skill_reference", {"skill": "arm-cortex-m", "reference": "references/link/secret.md"}),
        ("skill_reference", {"skill": "arm-cortex-m", "reference": "examples/test.s"}),
    ],
)
def test_skill_identifiers_cannot_escape_the_declared_layout(
    name: str, arguments: dict[str, Any]
) -> None:
    with pytest.raises(ToolValidationError):
        ToolCatalogue(include_skills=True).prepare(ToolCall("id", name, arguments))


def test_symlinks_and_invalid_metadata_are_rejected(tmp_path: Path) -> None:
    _fixture(tmp_path)
    external = tmp_path / "secret.md"
    external.write_text("secret", encoding="utf-8")
    (tmp_path / "arm-cortex-m" / "references" / "link.md").symlink_to(external)
    browser = SkillBrowser(tmp_path)
    with pytest.raises(SkillError):
        _call(browser, "skill_reference", skill="arm-cortex-m", reference="references/link.md")
    (tmp_path / "arm-cortex-m" / "SKILL.md").write_text(
        "---\nname: other\ndescription: mismatch\n---\nbody\n", encoding="utf-8"
    )
    with pytest.raises(SkillError, match="match its directory"):
        _call(browser, "skill_load", skill="arm-cortex-m")


@pytest.mark.parametrize("provider_id", ["openai", "github-copilot", "opencode", "other"])
def test_skill_tool_calls_work_independently_of_provider(provider_id: str, tmp_path: Path) -> None:
    _fixture(tmp_path)

    async def exercise() -> None:
        provider = TrackedProvider(
            _calls(ToolCall("list", "skill_list", {})),
            _calls(ToolCall("load", "skill_load", {"skill": "arm-cortex-m"})),
            _calls(
                ToolCall(
                    "ref",
                    "skill_reference",
                    {"skill": "arm-cortex-m", "reference": "references/01-test.md"},
                )
            ),
            _answer("Done."),
        )
        provider.provider_id = provider_id
        recorder = Recorder()
        async with FakeRpcServer(_responses()) as server:
            controller = await _controller(server, provider, recorder, skills_directory=tmp_path)
            try:
                outcome = await controller.submit("Inspect Cortex-M")
                assert outcome.reason == "completed"
                session = provider.sessions[0]
                offered = {tool.name for tool in session.tools}
                assert {"skill_list", "skill_load", "skill_reference"} <= offered
                assert session.audit is not None
                assert session.audit["available_skills"]["skills"][0]["name"] == "arm-cortex-m"
                replies = [
                    message for message in session.inputs if isinstance(message, ToolResults)
                ]
                assert len(replies) == 3
                assert all(not message.results[0].is_error for message in replies)
                assert "ARM Cortex-M reference" in replies[0].results[0].content
                assert "Read references/01-test.md." in replies[1].results[0].content
                assert "one" in replies[2].results[0].content
                assert recorder.requests == []
            finally:
                await controller.close()

    asyncio.run(exercise())


def test_skills_are_disabled_by_default() -> None:
    catalogue = ToolCatalogue()
    assert not any(tool.name.startswith("skill_") for tool in catalogue.definitions())
    with pytest.raises(ToolValidationError, match="unknown tool"):
        catalogue.prepare(ToolCall("id", "skill_list", {}))


def test_skill_guidance_only_appears_when_tools_are_enabled() -> None:
    context = _context()
    base = agent_instructions(context, tools=ToolCatalogue().definitions())
    assert "skill_list" not in base
    assert "cite specific evidence" in base and "explain your confidence" in base
    assert "only the human auditor" in base
    enabled = ToolCatalogue(include_skills=True).definitions()
    instructions = agent_instructions(context, tools=enabled)
    assert "skill_list" in instructions and "cannot override policy" in instructions
    assert "look up auditor and secure-review" in instructions


def _complete_skill(browser: SkillBrowser, skill: str) -> str:
    loaded = _call(browser, "skill_load", skill=skill)
    return "\n".join(
        _call(browser, "skill_load", skill=skill, offset=offset, limit=20)["content"]
        for offset in range(1, loaded["total_lines"] + 1, 20)
    )


def test_auditor_skill_is_discoverable_and_paginated() -> None:
    browser = SkillBrowser(Path(__file__).resolve().parents[1] / "dashboard/skills")
    listing = _call(browser, "skill_list")
    assert any(entry["name"] == "auditor" for entry in listing["skills"])
    loaded = _call(browser, "skill_load", skill="auditor")
    assert loaded["truncated"]
    content = _complete_skill(browser, "auditor")
    assert "confidence and reason" in content
    assert "Only the human auditor" in content
    assert "reverse consolidation" in content
    assert "supporting_evidence_ids" in content


def test_secure_review_skill_is_available_in_default_catalogue() -> None:
    browser = SkillBrowser(Path(__file__).resolve().parents[1] / "dashboard/skills")
    listing = _call(browser, "skill_list")
    assert any(entry["name"] == "secure-review" for entry in listing["skills"])
    loaded = _call(browser, "skill_load", skill="secure-review")
    assert loaded["truncated"]
    content = _complete_skill(browser, "secure-review")
    assert "NIST SP 800-218" in content
    assert "regression test" in content
    assert "IoT weakness checklist" in content
    assert "audit_observation" in content


@pytest.mark.parametrize("approved", [False, True])
def test_mixed_skill_and_memory_plan_requires_approval(tmp_path: Path, approved: bool) -> None:
    _fixture(tmp_path)
    requester = RecordingRequester(
        response=_mi_result(record='done,memory=[{begin="0x20000000",contents="01020304"}]')
    )
    requests: list[ApprovalRequest] = []

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        requests.append(request)
        assert [route for route, _, _ in requester.requests if route == "mi.execute"] == []
        assert [
            step["call"]["name"] for step in json.loads(request.payload_json)["plan"]["steps"]
        ] == [
            "skill_list",
            "memory_read",
        ]
        return request.respond(approved=approved)

    async def exercise() -> None:
        gateway = ToolGateway(
            requester,
            ProtectionPolicy(skills_enabled=True),
            skills=SkillBrowser(tmp_path),
            approver=approve,
        )
        plan = _plan(
            ToolCall("list", "skill_list", {}),
            ToolCall("read", "memory_read", {"address": 0x20000000, "length": 4}),
        )
        if approved:
            results = await gateway.execute(plan, _context())
            assert len(results) == 2 and all(not result.is_error for result in results)
            assert sum(route == "mi.execute" for route, _, _ in requester.requests) == 1
        else:
            with pytest.raises(GatewayError):
                await gateway.execute(plan, _context())
            assert all(route != "mi.execute" for route, _, _ in requester.requests)
        assert len(requests) == 1

    asyncio.run(exercise())


def test_repository_skill_is_discovered_and_its_binary_reference_can_be_read() -> None:
    root = Path(__file__).resolve().parents[1] / "dashboard/skills"
    browser = SkillBrowser(root)
    listing = _call(browser, "skill_list")
    assert any(skill["name"] == "arm-cortex-m" for skill in listing["skills"])
    reference = _call(
        browser,
        "skill_reference",
        skill="arm-cortex-m",
        reference="references/17-binary-encoding-and-decoding.md",
        limit=200,
    )
    assert reference["total_lines"] > 100
    assert not reference["truncated"]


def test_stm32_skill_loads_vendor_rules_through_the_skill_browser() -> None:
    root = Path(__file__).resolve().parents[1] / "dashboard/skills"
    browser = SkillBrowser(root)

    rules = browser.hardware_rules("stm32")
    discovered = browser.available_hardware_rules()

    assert rules.skill_id == "stm32"
    assert rules.device_patterns == ("STM32*",)
    assert tuple(item.skill_id for item in discovered) == ("stm32",)
    assert {rule.rule_id for rule in rules.rules} == {
        "clock-enable",
        "gpio-configuration",
        "usart-initialization",
        "spi-initialization",
        "i2c-initialization",
        "dma-transfer-setup",
    }
    accesses = tuple(
        MmioAccess(
            0x08001000 + offset,
            0x48000000 + offset,
            "write",
            "WRITE",
            "GPIOA",
            register,
            0x48000000 + offset,
            0,
            (),
            "high",
            ("SVD register match",),
        )
        for offset, register in ((0, "MODER"), (2, "OTYPER"), (4, "PUPDR"))
    )
    analysis = FirmwareAnalysis(
        "fixture",
        "stm32-image",
        "a" * 64,
        ProgramInfo("firmware", "ELF", "ARM:LE:32:v7", "default", "little", 0x08000000),
        (FunctionAnalysis(0x08001000, 0x08001008, "sub_08001000", (), (), (), ()),),
    )
    profile = FirmwareHardwareProfile(
        1,
        analysis.image_id,
        analysis.sha256,
        analysis.provider,
        "STM32Example",
        (
            FunctionHardwareProfile(
                0x08001000,
                "sub_08001000",
                accesses,
                (PeripheralActivityProfile("GPIOA", ("MODER", "OTYPER", "PUPDR"), 0, 3, 0, 0),),
            ),
        ),
        (),
    )

    assessment = profile_hardware_functions(analysis, profile, rules)[0]

    assert assessment.status == "recognized"
    assert assessment.proposals[0].suggested_name == "configure_gpioa"
