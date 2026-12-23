# Syscalls and the Exchange Area

## SVC dispatch (Cortex-M)

Applications issue syscalls through SVC with the syscall number as the SVC
immediate. The handler path:

```
svc_handler                       kernel/src/arch/asm-cortex-m/handler.c
  ├─ reads halfword at frame->pc - 2, masks the immediate
  ├─ indexes svc_lut[]             handler-svc-lut.c
  └─ adapter reads stacked r0, r1, r2 as arguments → gate_<name>()
```

Each syscall has a kernel gate `gate_*` in `kernel/src/syscalls/sysgate_*.c`
(e.g. `gate_send_ipc`, `gate_waitforevent`) — ideal breakpoints for
observing a single syscall. Userspace wrappers are `__sys_*` (UAPI) and
`sys_*` (Shield inline helpers).

## Syscall numbers (`Syscall` enum, `uapi/include/uapi/types.h`)

| ID | Name | ID | Name |
|---:|------|---:|------|
| 0 | `SYSCALL_EXIT` | 20 | `SYSCALL_GPIO_GET` |
| 1 | `SYSCALL_GET_PROCESS_HANDLE` | 21 | `SYSCALL_GPIO_SET` |
| 2 | `SYSCALL_GET_DEVICE_HANDLE` | 22 | `SYSCALL_GPIO_RESET` |
| 3 | `SYSCALL_YIELD` | 23 | `SYSCALL_GPIO_TOGGLE` |
| 4 | `SYSCALL_SLEEP` | 24 | `SYSCALL_GPIO_CONFIGURE` |
| 5 | `SYSCALL_START` | 25 | `SYSCALL_IRQ_ACKNOWLEDGE` |
| 6 | `SYSCALL_MAP_DEV` | 26 | `SYSCALL_IRQ_ENABLE` |
| 7 | `SYSCALL_MAP_SHM` | 27 | `SYSCALL_IRQ_DISABLE` |
| 8 | `SYSCALL_UNMAP_DEV` | 28 | `SYSCALL_GET_SHM_HANDLE` |
| 9 | `SYSCALL_UNMAP_SHM` | 29 | `SYSCALL_GET_DMA_STREAM_HANDLE` |
| 10 | `SYSCALL_SHM_SET_CREDENTIAL` | 30 | `SYSCALL_DMA_START_SREAM` (sic) |
| 11 | `SYSCALL_SEND_IPC` | 31 | `SYSCALL_DMA_SUSPEND_STREAM` |
| 12 | `SYSCALL_SEND_SIGNAL` | 32 | `SYSCALL_DMA_GET_STREAM_STATUS` |
| 13 | `SYSCALL_WAIT_FOR_EVENT` | 33 | `SYSCALL_SHM_GET_INFOS` |
| 14 | `SYSCALL_PM_MANAGE` | 34 | `SYSCALL_DMA_ASSIGN_STREAM` |
| 15 | `SYSCALL_PM_SET_CLOCK` | 35 | `SYSCALL_DMA_UNASSIGN_STREAM` |
| 16 | `SYSCALL_LOG` | 36 | `SYSCALL_DMA_GET_STREAM_INFO` |
| 17 | `SYSCALL_ALARM` | 37 | `SYSCALL_DMA_RESUME_STREAM` |
| 18 | `SYSCALL_GET_RANDOM` | 38/39 | autotest capa set/clear or reserved |
| 19 | `SYSCALL_GET_CYCLE` | | |

## The SVC exchange area

- Per task, at the **start of its RAM region**: metadata `s_svcexchange`,
  length `CONFIG_SVC_EXCHANGE_AREA_LEN` (Kconfig, range 64-1024, default
  128).
- Userspace symbols: `_s_svcexchange` / `_e_svcexchange` (section
  `.svcexchange`, Shield linker script). Rust UAPI uses symbol
  `EXCHANGE_AREA`.
- It is the only buffer the kernel reads/writes on behalf of a task:
  syscall payloads in (IPC data, log text, config structs), event payloads
  out.
- On exception entry the kernel can shrink the task data mapping to the
  exchange area only (`mgr_mm_resize_taskdata_to_svcexchange`).
- Userspace helpers: `copy_to_kernel()` / `copy_from_kernel()` (UAPI).

## Events delivered through the exchange area

Header written by `gate_waitforevent` (`uapi/include/uapi/types.h`):

```c
typedef struct exchange_event {
    uint8_t  type;     /* EventType                                  */
    uint8_t  length;   /* data[] length in bytes                     */
    uint16_t magic;    /* 0x4242                                     */
    uint32_t source;   /* taskh_t of sender, or devh_t for IRQ       */
    uint8_t  data[];
} exchange_event_t;
```

`EventType`: `EVENT_TYPE_NONE=0`, `IPC=1`, `SIGNAL=2`, `IRQ=4`, `DMA=8`,
`ALL=15` (bitmask in `waitforevent`).

### `sys_wait_for_event(mask, timeout)` semantics

- Checks pending **signals**, then **IRQs**, then **DMA**, then **IPC**.
- `timeout == -1`: non-blocking, returns `STATUS_AGAIN` if nothing pending.
- `timeout == 0`: block forever.
- `timeout > 0`: block with timeout (`STATUS_TIMEOUT`).
- Task state while blocked: `JOB_STATE_WAITFOREVENT`. A wakeup may set the
  interrupted syscall return to `STATUS_INTR`.

### IPC

- `sys_send_ipc(target, len)`: payload is first copied into the sender's
  exchange area; the kernel transfers it to the receiver's exchange area at
  delivery. Max payload: `CONFIG_SVC_EXCHANGE_AREA_LEN -
  sizeof(exchange_event_t)`.
- Sending **blocks** until the receiver consumes the event
  (`JOB_STATE_IPC_SEND_BLOCKED`); pending length is recorded in the
  receiver's `task_t.ipcs[sender_slot]`.

### Signals

Single-value notifications, non-blocking, stored in the receiver's
`task_t.sigs[sender_slot]`. `Signal` enum starts at `SIGNAL_ABORT=1`,
then `ALARM`, `BUS`, `CONT`, `ILL`, `IO`, `PIPE`, `POLL`, `TERM`, `TRAP`,
`USR1=11`, `USR2=12` (declaration order; autotest-only signals follow).

### IRQ and DMA events

A user IRQ fires → kernel masks it, queues the number in the owner's
`task_t.ints[]`, wakes the owner if waiting. The delivered event's
`source` is the owning device handle, `data` holds the IRQ number. The
task must re-enable with `SYSCALL_IRQ_ENABLE` after
`SYSCALL_IRQ_ACKNOWLEDGE`. DMA events follow the same model through
`task_t.dmas[]` with `dmah_t` handles.

## Return codes (`Status`, `uapi/include/uapi/types.h`)

| Value | Name | Value | Name |
|------:|------|------:|------|
| 0 | `STATUS_OK` | 6 | `STATUS_CRITICAL` |
| 1 | `STATUS_INVALID` | 7 | `STATUS_TIMEOUT` |
| 2 | `STATUS_DENIED` | 8 | `STATUS_AGAIN` |
| 3 | `STATUS_NO_ENTITY` | 9 | `STATUS_INTR` |
| 4 | `STATUS_BUSY` | 10 | `STATUS_DEADLK` |
| 5 | `STATUS_ALREADY_MAPPED` | 11 | `STATUS_NON_SENSE` |

`STATUS_NON_SENSE` is the "no return value assigned yet" sentinel used
while a syscall is asynchronous (`task_t.sysreturn` before completion,
with `sysretassigned == SECURE_FALSE`).
