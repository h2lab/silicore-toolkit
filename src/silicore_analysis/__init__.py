# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Provider-independent firmware analysis models and correlation."""

from .correlation import (
    CorrelationError,
    FirmwareHardwareProfile,
    FunctionHardwareProfile,
    MmioAccess,
    PeripheralActivityProfile,
    correlate_mmio,
    UnmatchedMemoryReference,
)
from .model import (
    AnalysisImportError,
    BasicBlock,
    CallReference,
    FirmwareAnalysis,
    FunctionAnalysis,
    IndirectArgument,
    IndirectReference,
    Instruction,
    MemoryReference,
    ProgramInfo,
    ReturnCall,
    SnapshotRead,
    import_provider_result,
)
from .profiler import (
    FunctionHardwareAssessment,
    FunctionNameProposal,
    HardwareRecognitionRule,
    HardwareRuleSet,
    NameAnnotation,
    NameApplicationError,
    apply_name_proposals,
    profile_hardware_functions,
    restore_name_proposals,
)
from .svd import SvdLoadError, load_svd_device

__all__ = [
    "AnalysisImportError",
    "BasicBlock",
    "CallReference",
    "CorrelationError",
    "FirmwareAnalysis",
    "FirmwareHardwareProfile",
    "FunctionAnalysis",
    "FunctionHardwareAssessment",
    "FunctionHardwareProfile",
    "FunctionNameProposal",
    "HardwareRecognitionRule",
    "HardwareRuleSet",
    "IndirectArgument",
    "IndirectReference",
    "Instruction",
    "MemoryReference",
    "MmioAccess",
    "NameAnnotation",
    "NameApplicationError",
    "PeripheralActivityProfile",
    "ProgramInfo",
    "ReturnCall",
    "SnapshotRead",
    "SvdLoadError",
    "UnmatchedMemoryReference",
    "apply_name_proposals",
    "correlate_mmio",
    "import_provider_result",
    "load_svd_device",
    "profile_hardware_functions",
    "restore_name_proposals",
]
