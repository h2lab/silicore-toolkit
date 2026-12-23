# Memory and Stacks

## Image layout

One linker run places the whole system; `zephyr/zephyr.map` in the build
directory is the authoritative placement record. Common sections: vector
table (`_vector_table`), kernel + application text/rodata, `.data`
(copied at boot), `.bss`/`.noinit`, and iterable sections for static
object records (`_static_thread_data`, devices, init entries). There are
no per-thread text/RAM regions: all threads share the image.

Thread stacks are ordinary objects placed where declared:
`K_THREAD_STACK_DEFINE` arrays (often in a dedicated `.noinit` region),
kernel stacks for system threads (`z_main_stack`, `z_idle_stacks`,
`z_interrupt_stacks` in `kernel/init.c`), or caller-provided buffers for
dynamic threads.

## Per-thread stack model

With `CONFIG_THREAD_STACK_INFO=y`, each thread carries:

```c
struct _thread_stack_info {
    uintptr_t start;   /* lowest thread-writable address               */
    size_t size;       /* writable size from start                     */
    size_t delta;      /* top reservation (TLS, random offset)         */
};
```

- Initial SP = `start + size - delta`. Stacks grow **down**.
- Instantaneous usage = initial SP − current/saved SP. This is **not** a
  high-water mark.
- A stack object is larger than the writable area: `K_THREAD_STACK_DEFINE`
  adds alignment and reserved space; `stack_obj` (userspace builds) points
  at the object base, `stack_info.start` at the writable base.
- TLS (`CONFIG_THREAD_LOCAL_STORAGE`) and stack-pointer randomization
  (`CONFIG_STACK_POINTER_RANDOM`) live inside `delta`.

## Stack instrumentation

| Option | Mechanism | Caveats |
|--------|-----------|---------|
| `CONFIG_INIT_STACKS=y` | fill with `0xAA` at creation; first non-`0xAA` from the bottom estimates the high-water mark | a real `0xAA` byte in data skews the estimate; proof of peak use requires painting verified for this build |
| `CONFIG_STACK_SENTINEL=y` | `0xF0F0F0F0` (`STACK_SENTINEL`) written at the lowest stack word, checked at context switch and some IRQ exits | detects overflow *after* the damage, at the next check; the overflowing write already corrupted the neighbor |
| `CONFIG_HW_STACK_PROTECTION=y` | MPU guard region or PSPLIM (Armv8-M) below the stack | faults at overflow time; check `secscan`/MPU state to confirm it is armed |
| `CONFIG_MPU_STACK_GUARD` | the MPU-based variant of the above | consumes an MPU region per context |

On Armv8-M, PSPLIM/MSPLIM provide hardware limit checks when configured;
a UsageFault/STKOF indicates a limit violation (see `arm-cortex-m`
fault references).

## ISR and system stacks

- Exceptions run on MSP. Per-CPU interrupt stack:
  `z_interrupt_stacks[cpu]` (size `CONFIG_ISR_STACK_SIZE`), top recorded
  in `_kernel.cpus[cpu].irq_stack`.
- Main thread stack: `z_main_stack` (`CONFIG_MAIN_STACK_SIZE`); idle:
  `z_idle_stacks` (`CONFIG_IDLE_STACK_SIZE`, commonly small).
- `CONFIG_INIT_STACKS` also paints the interrupt stacks.

## Heaps

Zephyr's kernel allocator is `sys_heap`/`k_heap` (`k_malloc` uses the
system heap sized by `CONFIG_HEAP_MEM_POOL_SIZE`); the C library may add
its own heap (`CONFIG_NEWLIB_LIBC`, picolibc options). Identify which
heaps exist from `.config` before heap forensics, and apply the generic
methodology from `arm-cortex-m-memory-analysis` (heap references).

## Userspace (`CONFIG_USERSPACE=y`)

When enabled, user threads (`K_USER`) run unprivileged under MPU-enforced
**memory domains** (`k_thread.mem_domain_info`), perform syscalls through
a validation layer (`syscall_frame`), and use split privilege stacks.
This changes stack layout and fault attribution substantially:

- A MemManage fault in Thread mode may be a legitimate userspace
  violation handled as a thread-fatal error, not a kernel bug.
- Privileged stack and user stack are distinct; SP analysis must pick the
  right one.

Most Cortex-M Zephyr firmware runs without userspace: verify
`CONFIG_USERSPACE` in `.config` before assuming either model. Without it,
every thread can corrupt any other thread's memory — isolation is not
enforced.

## Fault attribution recipe

1. `fault_info` (or read CFSR/HFSR/MMFAR/BFAR + stacked frame).
2. Identify the context: `_kernel.cpus[0].nested`, active SP bank
   (MSP = ISR/kernel path, PSP = thread).
3. Map the faulting PSP into a thread: compare with each thread's
   `stack_info` bounds (registry walk).
4. Check the thread's stack for overflow evidence: SP below
   `stack_info.start`, dead sentinel, exhausted `0xAA` fill.
5. Correlate the faulting address with `zephyr.map` placement (which
   object/section was hit).
