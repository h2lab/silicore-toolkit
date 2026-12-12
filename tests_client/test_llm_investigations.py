# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Investigation sheets preserve evidence, disclosure boundaries and target-read approval."""

import asyncio
from dataclasses import asdict
import io
import json
from pathlib import Path
import shutil
import subprocess
from typing import Any

from elftools.elf.elffile import ELFFile
from jsonschema import Draft202012Validator
import pytest

from silicore_dashboard.llm.approval import ApprovalRequest, ApprovalResponse
from silicore_dashboard.llm.composites.investigation import MAX_INVESTIGATION_BYTES, bound_sheet
from silicore_dashboard.llm.contracts import (
    ActionPlan,
    MemoryRegion,
    PlannedAction,
    PolicyOutcome,
    ToolCall,
)
from silicore_dashboard.llm.gateway import GatewayError, MAX_RESULT_BYTES, ToolGateway
from silicore_dashboard.llm.policy import ProtectionPolicy
from silicore_dashboard.llm.project.elf import ElfInspector
from silicore_dashboard.llm.project.function import hardware_accesses
from silicore_dashboard.llm.sources import SourceBrowser
from silicore_dashboard.llm.tools import ToolCatalogue, ToolValidationError
from test_llm_composites import _SvdRequester
from test_llm_elf import _call, _elf_bytes, _project
from test_llm_gateway import _context, _mi_result


def _plan(call: ToolCall) -> ActionPlan:
    return ActionPlan(
        "investigation",
        _context().context_id,
        "Investigate evidence",
        (PlannedAction(call, "Investigate"),),
    )


class Requester:
    def __init__(self) -> None:
        self.requests: list[tuple[str, Any]] = []

    async def request(self, method: str, params: Any = None, timeout: float = 60) -> Any:
        self.requests.append((method, params))
        if method == "target.context":
            return json.loads(json.dumps(asdict(_context())))
        if method == "target.status":
            return {"state": "stopped"}
        if method == "mi.execute":
            return _mi_result()
        raise AssertionError(f"unexpected target access: {method}")


@pytest.mark.parametrize("black_box", [False, True])
def test_investigations_are_advertised_with_matching_capabilities(black_box: bool) -> None:
    catalogue = ToolCatalogue()
    normal = {tool.name for tool in catalogue.definitions(black_box=black_box)}
    project = {tool.name for tool in catalogue.definitions(include_elf=True, black_box=black_box)}
    assert "investigate_function" not in normal
    assert {"investigate_fault", "investigate_peripheral"} <= normal
    assert "investigate_function" in project
    definition = next(
        tool
        for tool in catalogue.definitions(include_elf=True)
        if tool.name == "investigate_function"
    )
    assert Draft202012Validator(definition.input_schema).is_valid(
        {
            "function": "uart_send",
            "analysis_mode": "static",
            "include_callers": True,
            "caller_depth": 1,
            "callee_depth": 2,
            "include_source": True,
            "include_disassembly": True,
            "include_hardware_access": True,
        }
    )
    definition = next(
        tool for tool in catalogue.definitions() if tool.name == "investigate_peripheral"
    )
    assert Draft202012Validator(definition.input_schema).is_valid(
        {
            "peripheral": "USART2",
            "analysis_mode": "static",
            "include_svd": True,
            "include_datasheet": True,
            "include_firmware_usage": True,
            "include_register_values": False,
            "registers": [],
        }
    )


@pytest.mark.parametrize(
    "name,arguments",
    [
        ("investigate_function", {"function": "main", "analysis_mode": "automatic"}),
        ("investigate_function", {"function": "main", "caller_depth": 4}),
        ("investigate_function", {"function": "main", "callee_depth": True}),
        ("investigate_peripheral", {"peripheral": "GPIOA", "include_register_values": True}),
        (
            "investigate_peripheral",
            {
                "peripheral": "GPIOA",
                "analysis_mode": "dynamic",
                "include_register_values": True,
                "registers": [],
            },
        ),
        ("investigate_peripheral", {"peripheral": "GPIOA", "registers": ["CR", "cr"]}),
    ],
)
def test_invalid_investigations_are_rejected_before_access(name: str, arguments: Any) -> None:
    with pytest.raises(ToolValidationError):
        ToolCatalogue().prepare(ToolCall("invalid", name, arguments))


def test_function_sheet_uses_actual_disassembly_and_depth_limited_graph(tmp_path: Path) -> None:
    inspector = ElfInspector(_project(tmp_path, {"app.elf": _elf_bytes(calls=True)}))
    main = _call(inspector, "investigate_function", function="main", callee_depth=1)
    assert main["identity"]["function_size"] == 6
    assert main["operation"]["instructions"][0]["mnemonic"] == "bl"
    assert main["dependencies"]["callees"] == [
        {
            "caller": "main",
            "callee": "leaf",
            "instruction": "0x8000100",
            "depth": 1,
        }
    ]
    assert main["source_locations"]["unavailable_reason"]
    leaf = _call(
        inspector,
        "investigate_function",
        function="leaf",
        caller_depth=1,
        include_disassembly=False,
        include_source=False,
        include_hardware_access=False,
    )
    assert leaf["dependencies"]["callers"][0]["caller"] == "main"
    assert "operation" not in leaf
    assert "source_locations" not in leaf
    assert "hardware_interactions" not in leaf
    no_graph = _call(
        inspector, "investigate_function", function="main", caller_depth=0, callee_depth=0
    )
    assert no_graph["dependencies"]["callers"] == []
    assert no_graph["dependencies"]["callees"] == []
    assert no_graph["dependencies"]["functions_scanned"] == 0


@pytest.mark.parametrize("dwarf_version", [4, 5])
def test_investigation_combines_pages_and_reads_real_dwarf(
    tmp_path: Path, dwarf_version: int
) -> None:
    compiler = shutil.which("gcc")
    if compiler is None:
        pytest.skip("a host C compiler is required for this ELF/DWARF fixture")
    source = tmp_path / "function.c"
    source.write_text(
        "int main(void) {\nvolatile int value = 0;\n" + "value += 1;\n" * 60 + "return value;\n}\n"
    )
    executable = tmp_path / "function.elf"
    subprocess.run(
        [compiler, "-O0", "-g", f"-gdwarf-{dwarf_version}", "-o", str(executable), str(source)],
        check=True,
        capture_output=True,
    )
    inspector = ElfInspector(_project(tmp_path, {"function.elf": executable.read_bytes()}))
    sheet = _call(
        inspector, "investigate_function", function="main", caller_depth=0, callee_depth=0
    )
    assert sheet["operation"]["decoded_bytes"] > 512
    assert sheet["operation"]["complete"] is True
    assert any(
        location["file"].endswith("function.c")
        for location in sheet["source_locations"]["locations"]
    )


def test_arm_hardware_candidates_invalidate_unmodeled_register_state() -> None:
    def instruction(address: str, mnemonic: str, operands: str) -> dict[str, str]:
        return {"address": address, "mnemonic": mnemonic, "operands": operands}

    operations = [
        instruction("0x100", "movw", "r0, #0"),
        instruction("0x104", "movt", "r0, #0x4000"),
        instruction("0x108", "str", "r1, [r0, #4]"),
        instruction("0x10a", "add", "r0, r2"),
        instruction("0x10c", "ldr", "r1, [r0]"),
    ]
    result = hardware_accesses(
        ELFFile(io.BytesIO(_elf_bytes())),
        {
            "architecture": "ARM Thumb",
            "instructions": operations,
        },
    )
    assert result["accesses"] == [
        {
            "instruction": "0x108",
            "address": "0x40000004",
            "operation": "write",
            "evidence": "constant register base and immediate offset",
            "classification": "potential Arm hardware address",
        }
    ]
    assert result["unresolved_memory_instructions"] == 1
    assert result["complete"] is False


@pytest.mark.parametrize("dynamic", [False, True])
def test_function_gateway_uses_authorized_sources_and_approved_dynamic_reads(
    tmp_path: Path, dynamic: bool
) -> None:
    inspector = ElfInspector(_project(tmp_path))
    (tmp_path / "main.c").write_text("void main(void) {\n    uart_send();\n}\n")
    approvals: list[dict[str, Any]] = []

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        approvals.append(json.loads(request.payload_json))
        return request.respond(approved=True)

    async def run() -> None:
        client = Requester()
        gateway = ToolGateway(
            client,
            ProtectionPolicy(),
            elf=inspector,
            elf_current=lambda: True,
            sources=SourceBrowser(tmp_path),
            sources_current=lambda: True,
            approver=approve,
        )
        call = ToolCall(
            "function",
            "investigate_function",
            {
                "function": "main",
                "analysis_mode": "dynamic" if dynamic else "static",
            },
        )
        (result,) = await gateway.execute(_plan(call), _context())
        assert not result.is_error
        document = json.loads(result.content)
        if dynamic:
            assert document["result"]["analysis_mode"] == "dynamic"
            operations = document["result"]["operations"]
            sheet = operations[0]["observation"]["result"]
            assert [item["tool"] for item in operations] == [
                "investigate_function",
                "target_status",
                "register_values",
            ]
            assert approvals
        else:
            sheet = document["result"]
            assert all(method == "target.context" for method, _ in client.requests)
            assert not approvals
        assert "uart_send();" in sheet["source"]["snippets"][0]["content"]

    asyncio.run(run())


@pytest.mark.parametrize("denied", ["investigate_function", "read", "grep", "register_values"])
def test_function_investigation_cannot_bypass_underlying_prohibitions(denied: str) -> None:
    call = ToolCall(
        "function",
        "investigate_function",
        {
            "function": "main",
            "analysis_mode": "dynamic",
        },
    )
    assert (
        ProtectionPolicy(denied_tools=(denied,)).evaluate(_plan(call), _context()).outcome
        is PolicyOutcome.DENY
    )


def test_source_access_is_explicitly_unavailable_without_consent(tmp_path: Path) -> None:
    async def run() -> None:
        inspector = ElfInspector(_project(tmp_path))
        gateway = ToolGateway(
            Requester(), ProtectionPolicy(), elf=inspector, elf_current=lambda: True
        )
        call = ToolCall("function", "investigate_function", {"function": "main"})
        (result,) = await gateway.execute(_plan(call), _context())
        assert not result.is_error
        assert json.loads(result.content)["result"]["source"]["unavailable_reason"]

    asyncio.run(run())


def test_changed_sources_block_investigation_instead_of_returning_stale_evidence(
    tmp_path: Path,
) -> None:
    async def run() -> None:
        inspector = ElfInspector(_project(tmp_path))
        gateway = ToolGateway(
            Requester(),
            ProtectionPolicy(),
            elf=inspector,
            elf_current=lambda: True,
            sources=SourceBrowser(tmp_path),
            sources_current=lambda: False,
        )
        call = ToolCall("function", "investigate_function", {"function": "main"})
        (result,) = await gateway.execute(_plan(call), _context())
        assert result.is_error
        assert "source project changed" in result.content

    asyncio.run(run())


@pytest.mark.parametrize("values", [False, True])
def test_peripheral_sheet_reuses_prepared_svd_and_explicit_register_approval(
    tmp_path: Path, values: bool
) -> None:
    (tmp_path / "driver.c").write_text("void configure(void) { GPIOA->CR = 1; }\n")
    approvals: list[dict[str, Any]] = []

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        approvals.append(json.loads(request.payload_json))
        return request.respond(approved=True)

    async def run() -> None:
        client = _SvdRequester()
        gateway = ToolGateway(
            client,
            ProtectionPolicy(),
            sources=SourceBrowser(tmp_path),
            sources_current=lambda: True,
            approver=approve,
        )
        call = ToolCall(
            "peripheral",
            "investigate_peripheral",
            {
                "peripheral": "GPIOA",
                "registers": ["CR"] if values else [],
                "analysis_mode": "dynamic" if values else "static",
                "include_register_values": values,
            },
        )
        (result,) = await gateway.execute(_plan(call), _context())
        assert result.call_id == "peripheral"
        assert not result.is_error
        document = json.loads(result.content)["result"]
        assert document["peripheral"] == "GPIOA"
        operations = document["operations"]
        assert operations[0]["tool"] == "inspect_peripheral"
        firmware = operations[1]["observation"]["result"]
        assert "GPIOA->CR = 1" in firmware["source"]["snippets"][0]["content"]
        assert firmware["elf_symbols"]["unavailable_reason"]
        assert operations[2]["observation"]["result"]["unavailable_reason"]
        reads = [params for method, params, _ in client.requests if method == "svd.read_register"]
        if values:
            assert len(reads) == 1
            assert reads[0]["address"] == 0x48000004
            assert approvals[0]["rpc_calls"][1]["params"]["address"] == 0x48000004
        else:
            assert not reads
            assert not approvals
        assert len(result.content.encode("ascii")) <= MAX_RESULT_BYTES

    asyncio.run(run())


@pytest.mark.parametrize(
    "denied",
    [
        "investigate_peripheral",
        "memory_read",
        "svd_peripherals",
        "read",
        "grep",
        "elf_symbol_lookup",
    ],
)
def test_peripheral_investigation_cannot_bypass_underlying_prohibitions(denied: str) -> None:
    call = ToolCall(
        "peripheral",
        "investigate_peripheral",
        {
            "peripheral": "GPIOA",
            "analysis_mode": "dynamic",
            "include_register_values": True,
            "registers": ["CR"],
        },
    )
    decision = ProtectionPolicy(denied_tools=(denied,)).evaluate(_plan(call), _context())
    assert decision.outcome is PolicyOutcome.DENY


def test_peripheral_denied_ranges_block_exact_prepared_reads() -> None:
    async def run() -> None:
        client = _SvdRequester()
        gateway = ToolGateway(
            client,
            ProtectionPolicy(
                denied_memory=(MemoryRegion(0x48000004, 0x48000008, "protected", "auditor"),)
            ),
        )
        call = ToolCall(
            "peripheral",
            "investigate_peripheral",
            {
                "peripheral": "GPIOA",
                "analysis_mode": "dynamic",
                "include_register_values": True,
                "registers": ["CR"],
                "include_firmware_usage": False,
                "include_datasheet": False,
            },
        )
        with pytest.raises(GatewayError):
            await gateway.execute(_plan(call), _context())
        assert all(method != "svd.read_register" for method, _, _ in client.requests)

    asyncio.run(run())


def test_peripheral_uses_configured_document_search_without_inventing_device_filters() -> None:
    class Knowledge:
        async def execute(self, name: str, arguments: Any, timeout: float) -> dict[str, Any]:
            assert name == "knowledge_search"
            assert "USART2" in arguments["query"]
            assert arguments["limit"] == 8
            assert "device" not in arguments
            return {"results": [{"document_id": "manual", "section": "USART", "page": 12}]}

    async def run() -> None:
        gateway = ToolGateway(
            Requester(), ProtectionPolicy(knowledge_enabled=True), knowledge=Knowledge()
        )
        call = ToolCall(
            "peripheral",
            "investigate_peripheral",
            {
                "peripheral": "USART2",
                "include_svd": False,
                "include_firmware_usage": False,
            },
        )
        (result,) = await gateway.execute(_plan(call), _context())
        assert not result.is_error
        (operation,) = json.loads(result.content)["result"]["operations"]
        assert operation["tool"] == "knowledge_search"
        assert operation["observation"]["result"]["results"][0]["page"] == 12

    asyncio.run(run())


def test_failed_peripheral_read_keeps_original_id_and_partial_svd_observations() -> None:
    class FailedRead(_SvdRequester):
        async def request(self, method: str, params: Any = None, timeout: float = 60) -> Any:
            if method == "svd.read_register":
                return {"error": "register access failed"}
            return await super().request(method, params, timeout)

    async def approve(request: ApprovalRequest) -> ApprovalResponse:
        return request.respond(approved=True)

    async def run() -> None:
        gateway = ToolGateway(FailedRead(), ProtectionPolicy(), approver=approve)
        call = ToolCall(
            "peripheral",
            "investigate_peripheral",
            {
                "peripheral": "GPIOA",
                "analysis_mode": "dynamic",
                "include_register_values": True,
                "registers": ["CR"],
                "include_firmware_usage": False,
                "include_datasheet": False,
            },
        )
        (result,) = await gateway.execute(_plan(call), _context())
        assert result.call_id == "peripheral"
        assert result.is_error
        document = json.loads(result.content)["result"]
        assert document["complete"] is False
        nested = document["operations"][0]["observation"]["result"]
        assert nested["operations"][0]["tool"] == "svd_inspect"
        assert nested["operations"][1]["is_error"] is True

    asyncio.run(run())


def test_oversized_function_sheet_retains_structured_identity_and_omission_markers() -> None:
    sheet = bound_sheet(
        {
            "identity": {"function": "main"},
            "source": {"snippets": ["x" * 100000]},
            "dependencies": {"callees": []},
        }
    )
    assert sheet["identity"] == {"function": "main"}
    assert sheet["truncated"] is True
    assert sheet["omitted_evidence"] == ["source.snippets"]
    assert len(json.dumps(sheet, ensure_ascii=True).encode("ascii")) <= MAX_INVESTIGATION_BYTES
