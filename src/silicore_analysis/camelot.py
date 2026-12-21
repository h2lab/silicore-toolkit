# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Camelot-specific static input and operation classification."""

from .model import InputSourceKind, SensitiveOperationKind

_PRIVILEGED_CALLS = frozenset({"send_ipc", "get_process_handle"})
_PRIVILEGED_PREFIXES = ("__sys_", "sysgate_")


def classify_call(name: str) -> tuple[InputSourceKind | None, tuple[SensitiveOperationKind, ...]]:
    """Classify a normalized Camelot API basename.

    Parameters
    ----------
    name : str
        Lowercase, unqualified API name.

    Returns
    -------
    tuple[InputSourceKind or None, tuple[SensitiveOperationKind, ...]]
        Input and operation candidates, without asserting an OS identity,
        execution, payload origin or attacker control.
    """
    source: InputSourceKind | None = "kernel_exchange" if name == "copy_from_kernel" else None
    operations: tuple[SensitiveOperationKind, ...] = ()
    if name in _PRIVILEGED_CALLS or name.startswith(_PRIVILEGED_PREFIXES):
        operations = ("privileged_call",)
    return source, operations
