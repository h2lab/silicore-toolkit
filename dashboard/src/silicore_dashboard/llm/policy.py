# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Deterministic target protection using validated tools and local restrictions."""

from collections.abc import Iterable
from dataclasses import dataclass

from pyGdbToolkit.shared.address_analysis import MAX_ADDRESS_ANALYSIS_BYTES
from pyGdbToolkit.shared.firmware_identity import MAX_FIRMWARE_COMPARE_BYTES

from .composites.core import expand_composite_plan
from .composites.fault import cached_cpuid
from .contracts import (
    ActionEffect,
    ActionPlan,
    MemoryRegion,
    PolicyDecision,
    PolicyOutcome,
    TargetContext,
)
from .tools import PreparedCall, ToolCatalogue, ToolValidationError

_METADATA_TOOLS = frozenset(
    {
        "target_context",
        "target_status",
        "target_cores",
        "target_core",
        "svd_peripherals",
        "svd_inspect",
        "toolkit_commands",
        "toolkit_help",
        "register_names",
        "knowledge_search",
        "knowledge_get_document",
        "knowledge_get_section",
        "workspace_list",
        "skill_list",
        "skill_load",
        "skill_reference",
        "project_details",
    }
)
_OPAQUE_TOOLS = frozenset({"toolkit_command", "gdb_command", "ocd_command", "mi_command"})
_SOURCE_TOOLS = frozenset({"read", "glob", "grep"})
_ELF_TOOLS = frozenset(
    {
        "elf_inspect",
        "elf_sections",
        "elf_symbols",
        "elf_symbol_lookup",
        "elf_function_disassemble",
        "elf_address_lookup",
        "elf_relocations",
        "elf_memory_map",
        "investigate_function",
    }
)
_PRECEDENCE = {
    PolicyOutcome.ALLOW: 0,
    PolicyOutcome.REQUIRE_APPROVAL: 1,
    PolicyOutcome.DENY: 2,
}


@dataclass(frozen=True)
class ActionAssessment:
    """Local effects and explained decision for one proposed invocation."""

    call_id: str
    tool_name: str
    effects: tuple[ActionEffect, ...]
    decision: PolicyDecision


@dataclass(frozen=True)
class PlanAssessment:
    """Ordered action assessments and their aggregate; never an approval token."""

    plan_id: str
    target_context_id: str
    actions: tuple[ActionAssessment, ...]
    decision: PolicyDecision


def _region_key(region: MemoryRegion) -> tuple[int, int, str, str, str, str]:
    return region.start, region.end, region.kind, region.source, region.name, region.protection


def _describe(region: MemoryRegion) -> str:
    label = f"{region.name}: " if region.name else ""
    return (
        f"{label}[0x{region.start:x}, 0x{region.end:x}), "
        f"kind={region.kind}, protection={region.protection}, source={region.source}"
    )


class ProtectionPolicy:
    """Require auditor approval for target accesses and deny explicit local restrictions.

    Configuration is application-owned, copied at construction, and never taken
    from prompts or tool arguments. Memory-map metadata cannot grant permission.
    """

    def __init__(
        self,
        *,
        denied_tools: Iterable[str] = (),
        denied_memory: Iterable[MemoryRegion] = (),
        knowledge_enabled: bool = False,
        skills_enabled: bool = False,
        firmware_enabled: bool = False,
        firmware_analysis_enabled: bool = False,
    ) -> None:
        """Bind optional tool prohibitions and half-open protected address ranges."""
        self._catalogue = ToolCatalogue(
            include_knowledge=knowledge_enabled,
            include_skills=skills_enabled,
            include_firmware=firmware_enabled,
            include_firmware_analysis=firmware_analysis_enabled,
        )
        known = {
            definition.name
            for definition in self._catalogue.definitions(
                include_sources=True, include_project=True, include_elf=True, include_audit=True
            )
        }
        tools = tuple(denied_tools)
        if any(not isinstance(tool, str) or tool not in known for tool in tools):
            raise ValueError("denied_tools must contain known catalogue tool names")
        ranges = tuple(denied_memory)
        if any(
            not isinstance(region, MemoryRegion)
            or isinstance(region.start, bool)
            or isinstance(region.end, bool)
            or not isinstance(region.start, int)
            or not isinstance(region.end, int)
            for region in ranges
        ):
            raise ValueError("denied_memory must contain MemoryRegion objects with integer bounds")
        self._denied_tools = frozenset(tools)
        self._denied_memory = tuple(sorted(set(ranges), key=_region_key))

    def evaluate(self, plan: ActionPlan, context: TargetContext) -> PolicyDecision:
        """Assess the complete plan with DENY > REQUIRE_APPROVAL > ALLOW precedence."""
        return self.assess(plan, context).decision

    def assess(self, plan: ActionPlan, context: TargetContext) -> PlanAssessment:
        """Explain each action from local tool data, independently of model effect claims."""
        denied_composites = tuple(
            step.call
            for step in plan.steps
            if step.call.name in ("inspect_fault", "investigate_function", "investigate_peripheral")
            and step.call.name in self._denied_tools
        )
        try:
            composite = expand_composite_plan(plan, self._catalogue)
        except ToolValidationError:
            composite = None
        if composite is not None:
            plan = composite.expanded
        actions: list[ActionAssessment] = [
            ActionAssessment(
                call.call_id,
                call.name,
                (ActionEffect.UNKNOWN,),
                PolicyDecision(PolicyOutcome.DENY, ("tool is prohibited by local configuration",)),
            )
            for call in denied_composites
        ]
        for step in plan.steps:
            try:
                prepared = self._catalogue.prepare(step.call)
            except ToolValidationError as error:
                actions.append(
                    ActionAssessment(
                        step.call.call_id,
                        step.call.name,
                        (ActionEffect.UNKNOWN,),
                        PolicyDecision(PolicyOutcome.DENY, (str(error),)),
                    )
                )
                continue
            actions.append(
                ActionAssessment(
                    prepared.call_id,
                    prepared.name,
                    prepared.effects,
                    self._assess_call(prepared, context),
                )
            )
        reasons = [
            f"{action.call_id} ({action.tool_name}): {reason}"
            for action in actions
            for reason in action.decision.reasons
        ]
        outcome = max((action.decision.outcome for action in actions), key=_PRECEDENCE.__getitem__)
        if plan.target_context_id != context.context_id:
            outcome = PolicyOutcome.DENY
            reasons.insert(
                0, "plan is bound to a different target context; a fresh plan is required"
            )
        return PlanAssessment(
            plan.plan_id,
            plan.target_context_id,
            tuple(actions),
            PolicyDecision(outcome, tuple(reasons)),
        )

    def _assess_call(self, call: PreparedCall, context: TargetContext) -> PolicyDecision:
        if call.name in self._denied_tools:
            return PolicyDecision(
                PolicyOutcome.DENY, ("tool is prohibited by local configuration",)
            )
        if call.name in {
            "report_prepare",
            "report_snapshot",
            "report_generate",
            "report_context",
            "audit_requirements",
            "audit_evidence",
            "audit_propose",
            "audit_observation",
        }:
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                ("share product review metadata or journal a draft; not a compliance decision",),
            )
        if call.name == "investigation_firmware":
            if self._denied_tools & {"grep", "read", "elf_symbol_lookup"}:
                return PolicyDecision(
                    PolicyOutcome.DENY,
                    ("underlying firmware evidence tool is prohibited by local configuration",),
                )
            return PolicyDecision(
                PolicyOutcome.ALLOW,
                ("read-only authorized sources and transferred ELF symbol evidence",),
            )
        if call.name == "investigation_unavailable":
            return PolicyDecision(
                PolicyOutcome.ALLOW, ("explicit unavailable evidence, without target access",)
            )
        if call.name == "inspect_peripheral":
            arguments = call.tool_call().arguments
            if "svd_peripherals" in self._denied_tools:
                return PolicyDecision(
                    PolicyOutcome.DENY,
                    ("underlying SVD tool is prohibited by local configuration",),
                )
            if arguments["include_values"]:
                if "memory_read" in self._denied_tools:
                    return PolicyDecision(
                        PolicyOutcome.DENY,
                        ("underlying memory tool is prohibited by local configuration",),
                    )
                return PolicyDecision(
                    PolicyOutcome.REQUIRE_APPROVAL,
                    (
                        "prepare SVD metadata, then assess and approve exact selected register reads",
                    ),
                )
            return PolicyDecision(
                PolicyOutcome.ALLOW, ("SVD metadata inspection without peripheral memory access",)
            )
        if (
            call.name == "svd_inspect"
            and "svd_peripherals" in self._denied_tools
            or call.name in ("svd_read_register", "analyze_address", "firmware_identity_check")
            and "memory_read" in self._denied_tools
            or call.name == "diagnostic_registers"
            and "register_values" in self._denied_tools
        ):
            return PolicyDecision(
                PolicyOutcome.DENY, ("underlying tool is prohibited by local configuration",)
            )
        if call.name in _SOURCE_TOOLS:
            return PolicyDecision(
                PolicyOutcome.ALLOW,
                (
                    "read-only access to the loaded local project; results are disclosed to the provider",
                ),
            )
        if call.name in _ELF_TOOLS:
            if call.name == "investigate_function":
                arguments = call.tool_call().arguments
                if arguments["include_source"] and self._denied_tools & {"grep", "read"}:
                    return PolicyDecision(
                        PolicyOutcome.DENY,
                        ("underlying source tool is prohibited by local configuration",),
                    )
                if arguments["analysis_mode"] == "dynamic":
                    if "register_values" in self._denied_tools:
                        return PolicyDecision(
                            PolicyOutcome.DENY,
                            ("underlying register tool is prohibited by local configuration",),
                        )
                    return PolicyDecision(
                        PolicyOutcome.REQUIRE_APPROVAL,
                        ("dynamic investigation reads stopped-target CPU register values",),
                    )
            return PolicyDecision(
                PolicyOutcome.ALLOW,
                (
                    "read-only local analysis of a transferred project ELF artifact; "
                    "results are disclosed to the provider",
                ),
            )
        if call.name in _OPAQUE_TOOLS:
            if self._denied_tools or self._denied_memory:
                return PolicyDecision(
                    PolicyOutcome.DENY,
                    ("opaque commands cannot enforce configured tool/address prohibitions",),
                )
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (
                    "opaque command may write memory, resume/reset cores, modify flash/OTP "
                    "or debug protection, and execute host scripts or access host files",
                    "command text and model safety claims cannot establish safe effects",
                ),
            )
        if call.name == "investigate_fault":
            if "memory_read" in self._denied_tools or "register_values" in self._denied_tools:
                return PolicyDecision(
                    PolicyOutcome.DENY, ("underlying tool is prohibited by local configuration",)
                )
            if self._denied_memory:
                return PolicyDecision(
                    PolicyOutcome.DENY,
                    (
                        "fault_info reads fault registers and register-selected stacked memory, "
                        "so configured address prohibitions cannot be enforced",
                    ),
                )
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (
                    "the fixed fault_info toolkit command reads fault status registers and "
                    "stacked exception memory on the halted target",
                ),
            )
        if call.name == "firmware_identity_check":
            if self._denied_memory:
                return PolicyDecision(
                    PolicyOutcome.DENY,
                    (
                        "firmware identity verification reads back every loadable ELF region, "
                        "determined by the loaded artifacts rather than plan arguments, so "
                        "configured address prohibitions cannot be enforced",
                    ),
                )
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (
                    "reads back every file-backed loadable ELF region from the target "
                    f"(up to {MAX_FIRMWARE_COMPARE_BYTES} bytes in total) to compare the "
                    "observed firmware with the loaded ELF artifacts",
                    "memory reads may clear status bits or consume FIFO data; declared "
                    "flash regions are not evidence of side-effect-free access",
                ),
            )
        if call.name == "firmware_list":
            return PolicyDecision(
                PolicyOutcome.ALLOW,
                ("local firmware image identifiers and metadata are disclosed to the provider",),
            )
        if call.name == "firmware_record_conclusion":
            if (
                "svd_sha256" in call.tool_call().arguments
                and "svd_peripherals" in self._denied_tools
            ):
                return PolicyDecision(
                    PolicyOutcome.DENY, ("underlying SVD metadata is prohibited",)
                )
            return PolicyDecision(
                PolicyOutcome.ALLOW,
                ("appends an unapproved interpretation to the local conversation journal",),
            )
        if call.name == "firmware_hardware_evidence":
            view = call.tool_call().arguments["view"]
            if (
                view
                not in (
                    "references",
                    "input_sources",
                    "sensitive_operations",
                    "call_paths",
                    "camelot_exchange",
                    "indirect_references",
                    "indirect_failures",
                )
                and "svd_peripherals" in self._denied_tools
            ):
                return PolicyDecision(
                    PolicyOutcome.DENY, ("underlying SVD metadata is prohibited",)
                )
            reasons: tuple[str, ...] = (
                "discloses firmware-derived static reference and SVD correlation evidence "
                "to the model provider; no target memory is read",
                "SVD mappings are candidates, not proof of runtime access or of a match "
                "between the SVD and the analyzed device",
            )
            if (isinstance(view, str) and view.startswith("indirect_")) or (
                call.tool_call().arguments["include_indirect"] is True
            ):
                reasons += (
                    "indirect evidence may disclose values read from the firmware snapshot "
                    "and inferred call arguments",
                )
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                reasons,
            )
        if call.name == "firmware_dynamic":
            arguments = call.tool_call().arguments
            dynamic_reasons = [
                "runs local emulation and persists captured data and firmware-derived evidence",
                "the trace describes a modeled execution, not observed live execution",
                "a timed-out operation may continue writing its result",
            ]
            if arguments.get("mode") == "target":
                if self._denied_tools & {"memory_read", "register_values", "diagnostic_registers"}:
                    return PolicyDecision(
                        PolicyOutcome.DENY, ("underlying target reads are prohibited",)
                    )
                if "svd_peripherals" in self._denied_tools and context.svd_file.value is not None:
                    return PolicyDecision(
                        PolicyOutcome.DENY, ("underlying target SVD metadata is prohibited",)
                    )
                from silicore_dashboard.analysis.dynamic_request import parse_memory

                for address, length in parse_memory(arguments.get("memory", []), target=True):
                    if not isinstance(length, int):
                        return PolicyDecision(PolicyOutcome.DENY, ("invalid target range",))
                    for region in self._denied_memory:
                        if address < region.end and region.start < address + length:
                            return PolicyDecision(
                                PolicyOutcome.DENY,
                                (f"read overlaps locally prohibited range: {_describe(region)}",),
                            )
                    dynamic_reasons.append(
                        f"reads [0x{address:x}, 0x{address + length:x}) from target"
                    )
                dynamic_reasons.append("target reads may have MMIO side effects")
            return PolicyDecision(PolicyOutcome.REQUIRE_APPROVAL, tuple(dynamic_reasons))
        if call.name in {"firmware_analyze", "firmware_cfg"}:
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (
                    "analyzes the selected local image and saves a result; some providers also "
                    "modify a native analysis project; no target memory is read",
                    "a timed-out or cancelled analysis may continue running",
                ),
            )
        if call.name in {"firmware_paths", "firmware_check_path", "firmware_reachability"}:
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (
                    "discloses firmware-derived paths and symbolic constraints to the model; "
                    "no target memory is read",
                    "a timed-out or cancelled symbolic exploration may continue running",
                ),
            )
        if call.name == "firmware_resolve_indirect":
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (
                    "analyzes local firmware and saves reconstructed reference evidence; "
                    "the result can contain snapshot values and call arguments, "
                    "but no target memory is read",
                    "a timed-out or cancelled data-flow scan may continue running",
                ),
            )
        if call.name == "project_firmware_functions" and self._denied_tools & {
            "firmware_functions",
            "project_details",
        }:
            return PolicyDecision(
                PolicyOutcome.DENY, ("underlying project or firmware disclosure is prohibited",)
            )
        if call.name == "project_camelot_exchange":
            if self._denied_tools & {
                "project_details",
                "firmware_hardware_evidence",
                "elf_inspect",
            }:
                return PolicyDecision(
                    PolicyOutcome.DENY, ("underlying project or firmware disclosure is prohibited",)
                )
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                ("discloses linked firmware and transferred Camelot project build metadata",),
            )
        if call.name in ("firmware_functions", "firmware_decompile", "project_firmware_functions"):
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (
                    "discloses firmware-derived function information to the model provider; "
                    "decompilation may reveal firmware code",
                ),
            )
        if call.name == "firmware_dump_candidates":
            if "memory_read" in self._denied_tools or self._denied_memory:
                return PolicyDecision(
                    PolicyOutcome.DENY,
                    ("candidate endpoint reads cannot enforce configured memory prohibitions",),
                )
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (
                    "samples the first and last byte of server-declared Flash regions on "
                    "the stopped target; endpoint addresses are not known until discovery",
                    "declared Flash is not proof that reads are safe or the region is complete",
                ),
            )
        if call.name == "firmware_dump_region":
            if "memory_read" in self._denied_tools:
                return PolicyDecision(
                    PolicyOutcome.DENY, ("memory reads are prohibited by local configuration",)
                )
            decision = self._memory_read(call, context)
            if decision.outcome is PolicyOutcome.DENY:
                return decision
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (
                    *decision.reasons,
                    "uses firmware.dump.read in blocks of at most 1 MiB and saves the acquired "
                    "bytes persistently in the local firmware workspace; "
                    "bytes are not returned to the model",
                ),
            )
        if call.name in ("memory_read", "svd_read_register", "analyze_address"):
            return self._memory_read(call, context)
        if call.name in ("register_values", "diagnostic_registers"):
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                ("reading target register values is target access, not catalogue metadata",),
            )
        if call.name == "fault_decode":
            if call.tool_call().arguments["use_cached_cpuid"]:
                try:
                    cached_cpuid(context)
                except ValueError as error:
                    return PolicyDecision(PolicyOutcome.DENY, (str(error),))
                return PolicyDecision(
                    PolicyOutcome.REQUIRE_APPROVAL,
                    ("reuse the context's previously observed CPUID without a new target read",),
                )
            return PolicyDecision(
                PolicyOutcome.ALLOW,
                ("decode previously captured data without additional target reads",),
            )
        if call.name == "target_select_core":
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (
                    "attaching/selecting a core may halt it and changes the target context",
                    "later steps require a fresh context and a new assessment",
                ),
            )
        if call.name == "workspace_erase":
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (
                    "deleting a server workspace file is a persistent filesystem change; "
                    "auditor approval is required and deletion cannot be rolled back",
                ),
            )
        if call.name == "workspace_upload":
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                ("upload writes generated text to the server workspace and may overwrite a file",),
            )
        if call.name == "workspace_download":
            return PolicyDecision(
                PolicyOutcome.REQUIRE_APPROVAL,
                (
                    "download saves the named file in a new private directory on the client; "
                    "one approval covers its chunks, and file contents are not sent to the model",
                ),
            )
        if call.name in _METADATA_TOOLS and call.effects == (ActionEffect.OBSERVE,):
            return PolicyDecision(
                PolicyOutcome.ALLOW,
                ("explicitly listed metadata query; no requested memory read or execution change",),
            )
        return PolicyDecision(PolicyOutcome.DENY, ("no protection rule exists for this operation",))

    def _memory_read(self, call: PreparedCall, context: TargetContext) -> PolicyDecision:
        arguments = call.tool_call().arguments
        start = arguments["address"]
        length = (
            MAX_ADDRESS_ANALYSIS_BYTES if call.name == "analyze_address" else arguments["length"]
        )
        if not isinstance(start, int) or not isinstance(length, int):
            return PolicyDecision(PolicyOutcome.DENY, ("memory read requires integer bounds",))
        if call.name == "analyze_address":
            # The GDB-side analysis clamps the observed window to the address domain.
            length = min(length, 2**64 - start)
        end = start + length
        prohibited = [
            _describe(region)
            for region in self._denied_memory
            if start < region.end and region.start < end
        ]
        if prohibited:
            return PolicyDecision(
                PolicyOutcome.DENY,
                tuple(f"read overlaps locally prohibited range: {region}" for region in prohibited),
            )
        read = (
            f"address analysis reads up to {length} bytes"
            if call.name == "analyze_address"
            else f"read {length} bytes"
        )
        reasons = [
            f"{read} from [0x{start:x}, 0x{end:x}); auditor approval is required",
            "memory reads may clear status bits or consume FIFO data; RAM/ROM/flash labels "
            "and access protections are not evidence of side-effect-free access",
        ]
        if call.name == "svd_read_register":
            reasons.append(
                f"SVD register access: {arguments['register_access']}; "
                "missing access information and readable attributes do not prove a read is safe"
            )
        memory_map = context.memory_map
        if memory_map.unavailable_reason is not None:
            reasons.append(f"memory map unavailable: {memory_map.unavailable_reason}")
        else:
            overlaps = sorted(
                (
                    region
                    for region in memory_map.regions
                    if start < region.end and region.start < end
                ),
                key=_region_key,
            )
            if not overlaps:
                reasons.append("read is outside all declared memory regions")
            else:
                reasons.extend(f"declared region: {_describe(region)}" for region in overlaps)
                if not any(region.start <= start and end <= region.end for region in overlaps):
                    reasons.append(
                        "no single declared region covers the read; it crosses region "
                        "boundaries or includes unmapped bytes"
                    )
        return PolicyDecision(PolicyOutcome.REQUIRE_APPROVAL, tuple(reasons))
