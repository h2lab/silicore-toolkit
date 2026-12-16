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
from .svd import SvdLoadError, load_svd_device

__all__ = [
    "AnalysisImportError",
    "BasicBlock",
    "CallReference",
    "CorrelationError",
    "FirmwareAnalysis",
    "FirmwareHardwareProfile",
    "FunctionAnalysis",
    "FunctionHardwareProfile",
    "IndirectArgument",
    "IndirectReference",
    "Instruction",
    "MemoryReference",
    "MmioAccess",
    "PeripheralActivityProfile",
    "ProgramInfo",
    "ReturnCall",
    "SnapshotRead",
    "SvdLoadError",
    "UnmatchedMemoryReference",
    "correlate_mmio",
    "import_provider_result",
    "load_svd_device",
]
