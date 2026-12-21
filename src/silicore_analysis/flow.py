# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Conservative source and sensitive-operation discovery from normalized firmware analysis."""

from dataclasses import replace

from . import camelot
from .model import (
    FirmwareAnalysis,
    InputSource,
    InputSourceKind,
    SensitiveOperation,
    SensitiveOperationKind,
)

_INPUT_API_KINDS: dict[str, InputSourceKind] = {
    "recv": "network",
    "recvfrom": "network",
    "recvmsg": "network",
    "lwip_recv": "network",
    "lwip_recvfrom": "network",
    "netconn_recv": "network",
    "zsock_recv": "network",
    "zsock_recvfrom": "network",
    "uart_poll_in": "uart",
    "uart_fifo_read": "uart",
    "uart_read": "uart",
    "uart_rx_enable": "uart",
    "hal_uart_receive": "uart",
    "hal_uart_receive_it": "uart",
    "hal_uart_receive_dma": "uart",
    "usb_read": "usb",
    "usbd_ep_read": "usb",
    "usbd_cdc_receive_packet": "usb",
    "tud_cdc_read": "usb",
    "fread": "file",
    "fgets": "file",
    "fgetc": "file",
    "getline": "file",
    "fs_read": "file",
    "read_file": "file",
    "recv_ipc": "ipc",
    "receive_ipc": "ipc",
    "ipc_receive": "ipc",
    "msg_receive": "ipc",
    "message_receive": "ipc",
    "k_msgq_get": "ipc",
    "k_pipe_get": "ipc",
    "k_mbox_get": "ipc",
    "adc_read": "driver",
    "device_read": "driver",
    "gpio_pin_get_raw": "driver",
    "i2c_read": "driver",
    "sensor_channel_get": "driver",
    "sensor_sample_fetch": "driver",
    "spi_read": "driver",
}

_CALL_OPERATION_KINDS: dict[str, tuple[SensitiveOperationKind, ...]] = {
    "memcpy": ("copy",),
    "memcpy_s": ("copy",),
    "memmove": ("copy",),
    "memmove_s": ("copy",),
    "strcat": ("copy",),
    "strcpy": ("copy",),
    "strlcpy": ("copy",),
    "strncat": ("copy",),
    "strncpy": ("copy",),
    "sprintf": ("copy",),
    "snprintf": ("copy",),
    "vsprintf": ("copy",),
    "vsnprintf": ("copy",),
    "local_memcpy": ("copy",),
    "malloc": ("allocation",),
    "calloc": ("allocation",),
    "realloc": ("allocation",),
    "free": ("allocation",),
    "k_malloc": ("allocation",),
    "k_calloc": ("allocation",),
    "k_realloc": ("allocation",),
    "k_free": ("allocation",),
    "kmalloc": ("allocation",),
    "kfree": ("allocation",),
    "flash_write": ("persistent_write",),
    "flash_area_write": ("persistent_write",),
    "fs_write": ("persistent_write",),
    "nvs_write": ("persistent_write",),
    "settings_save_one": ("persistent_write",),
    "storage_write": ("persistent_write",),
    "longjmp": ("control_flow_transfer",),
    "siglongjmp": ("control_flow_transfer",),
    "setcontext": ("control_flow_transfer",),
}

_PLATFORM_CALL_CLASSIFIERS = (camelot.classify_call,)


def _symbol_name(name: str | None) -> str | None:
    if name is None or not name.strip():
        return None
    return name.rsplit("::", 1)[-1].strip().casefold()


def discover_static_inputs_and_operations(analysis: FirmwareAnalysis) -> FirmwareAnalysis:
    """Add bounded API and memory-reference candidates to a firmware analysis.

    API basenames in the built-in catalog and platform-specific syscall prefixes are
    classified. Other ambiguous APIs are not guessed, and this function does not infer
    attacker control, reachability, data dependency, or vulnerability.

    Parameters
    ----------
    analysis : FirmwareAnalysis
        Provider-neutral analysis with resolved call and memory-reference metadata.

    Returns
    -------
    FirmwareAnalysis
        A copy augmented with input-source and sensitive-operation candidates.
        Existing flow paths are preserved and no new paths are inferred.
    """
    sources = set(analysis.input_sources)
    operations = set(analysis.sensitive_operations)
    for function in analysis.functions:
        for call in function.calls:
            name = _symbol_name(call.target_name)
            if name is None:
                continue
            source_kinds = {_INPUT_API_KINDS.get(name)}
            operation_kinds = set(_CALL_OPERATION_KINDS.get(name, ()))
            for classify_call in _PLATFORM_CALL_CLASSIFIERS:
                source_kind, platform_operations = classify_call(name)
                source_kinds.add(source_kind)
                operation_kinds.update(platform_operations)
            for source_kind in source_kinds:
                if source_kind is None:
                    continue
                sources.add(
                    InputSource(
                        kind=source_kind,
                        function_address=function.start,
                        instruction_address=call.source,
                        target_name=call.target_name,
                        target_address=call.target,
                    )
                )
            for operation_kind in operation_kinds:
                operations.add(
                    SensitiveOperation(
                        kind=operation_kind,
                        function_address=function.start,
                        instruction_address=call.source,
                        target_name=call.target_name,
                        target_address=call.target,
                    )
                )
        for reference in function.memory_references:
            operations.add(
                SensitiveOperation(
                    kind="memory_access",
                    function_address=function.start,
                    instruction_address=reference.source,
                    target_name=None,
                    target_address=reference.target,
                    reference_kind=reference.kind,
                )
            )
    return replace(
        analysis,
        input_sources=tuple(
            sorted(
                sources,
                key=lambda item: (
                    item.function_address,
                    item.instruction_address,
                    item.target_address if item.target_address is not None else -1,
                    item.target_name or "",
                    item.kind,
                ),
            )
        ),
        sensitive_operations=tuple(
            sorted(
                operations,
                key=lambda item: (
                    item.function_address,
                    item.instruction_address,
                    item.kind,
                    item.target_address if item.target_address is not None else -1,
                    item.reference_kind or "",
                ),
            )
        ),
    )
