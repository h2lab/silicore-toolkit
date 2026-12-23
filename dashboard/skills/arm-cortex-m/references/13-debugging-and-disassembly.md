# 13 — Debugging and Disassembly

For an evidence-based investigation workflow, see
[dynamic analysis with GDB](../../arm-cortex-m-reverse-engineering/references/09-dynamic-analysis-with-gdb.md).
For identifying memory corruption, see
[memory corruption and invalid accesses](../../arm-cortex-m-memory-analysis/references/10-memory-corruption.md).

## CoreSight debug components

| Block | Purpose |
|---|---|
| SWD / JTAG (DP+AP) | Debug port; SWD is 2-pin (SWDIO/SWCLK), standard on Cortex-M |
| BPU / FPB | Hardware breakpoints (typically 4–8 on flash) + patch remap (M3/M4 FPB) |
| DWT | Watchpoints (2–4), cycle counter, PC sampling, profiling counters |
| ITM `[v7+]` | printf-style trace over SWO (stimulus ports) |
| ETM / MTB | Full / micro instruction trace (silicon option) |
| TPIU | Trace pin formatting (SWO = UART/Manchester) |

## DWT cycle counter (the measurement primitive)

```c
CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
DWT->CYCCNT = 0;
DWT->CTRL  |= DWT_CTRL_CYCCNTENA_Msk;
/* ... code under test ... */
uint32_t cycles = DWT->CYCCNT;
```

- 32-bit, core-clock granularity; wraps silently. Not present on
  v6-M (M0/M0+ use SysTick or a timer instead).

## Breakpoints and semihosting

- `BKPT #imm` halts under a debugger; **without** a debugger it escalates
  to HardFault (or lockup at HardFault priority) — strip semihosting
  (`--specs=nosys.specs` or rdimon only in debug builds).
- Semihosting printf is convenient but stops the core on every call;
  prefer ITM (`ITM_SendChar`) or RTT-style memory channels for timing-
  sensitive work.

## Fault triage procedure (pairs with `07`)

1. In the HardFault handler, determine the active stack from EXC_RETURN
   bit 2: `TST lr, #4` → MSP or PSP.
2. The stacked frame (R0–R3, R12, LR, **PC**, xPSR) gives the faulting PC
   and the caller (LR).
3. Read CFSR (0xE000ED28); if BFARVALID/MMARVALID, BFAR/MMFAR hold the
   offending data address.
4. Map the PC to source: `arm-none-eabi-addr2line -e app.elf -f -C 0x...`.

```c
__attribute__((naked)) void HardFault_Handler(void)
{
    __asm volatile(
        "tst lr, #4            \n"
        "ite eq                \n"
        "mrseq r0, msp         \n"
        "mrsne r0, psp         \n"
        "b hardfault_c_handler \n");
}
```

(v6-M variant: use MOVS/BEQ instead of ITE.)

## Disassembly workflow

```sh
arm-none-eabi-objdump -d  app.elf          # disassemble code sections
arm-none-eabi-objdump -dS app.elf          # interleave source (-g builds)
arm-none-eabi-objdump -D -bbinary -marm -Mforce-thumb dump.bin  # raw binary
arm-none-eabi-nm --size-sort app.elf       # symbol sizes
arm-none-eabi-readelf -A app.elf           # EABI attributes (FP ABI, arch)
```

## Reading a listing

```text
08000314 <delay_us>:
 8000314: b510        push  {r4, lr}
 8000316: 4604        mov   r4, r0
 8000318: f44f 7006   mov.w r0, #536      ; 32-bit encoding (f prefix)
 800031c: 3801        subs  r0, #1
 800031e: d1fd        bne.n 800031c <delay_us+0x8>
 8000320: bd10        pop   {r4, pc}
```

- 4 hex digits = 16-bit encoding; `f...`/8-digit pairs = 32-bit Thumb-2.
- `.n`/`.w` suffixes show narrow/wide encoding choice.
- Branch targets are resolved to `symbol+offset` — follow them to spot
  veneers (`__via_veneer`, `.text.__gnu_thumb1_case_*` switch helpers).
- Literal pools appear as `.word` data after functions; a `ldr r0, [pc,
  #n]` nearby loads them.
- An odd address in a function pointer or vector entry is **correct**
  (Thumb bit), not corruption.

## GDB specifics

```text
(gdb) info registers            # core regs + xPSR
(gdb) p/x $xpsr                 # IPSR in low 9 bits
(gdb) x/8xw $msp                # stacked exception frame
(gdb) set $pc = Reset_Handler   # restart without reset
(gdb) monitor reset halt        # probe-specific (OpenOCD/J-Link)
```

- `$lr` of 0xFFFFFFxx inside a handler is EXC_RETURN, not a code address.
- Modern GDB unwinds through exception frames on Cortex-M; a broken
  backtrace usually means a corrupted stack or missing `-g`.
- Hardware watchpoints (DWT) are the tool for "who corrupts this
  variable": `watch -l var` (ranges limited: 2–4 comparators).

## Agent watchpoints

- Disassembling raw binaries without `-Mforce-thumb` yields ARM-state
  garbage: Cortex-M is Thumb-only.
- A HardFault with stacked PC pointing to valid-looking code: check CFSR
  for IMPRECISERR — the real culprit is an earlier buffered store to a bad
  address; re-test with CCR.DISDEFWR or insert DSBs to make it precise.
- CYCCNT-based measurements must subtract measurement overhead and be done
  with interrupts masked or they include ISR time.
- Flash breakpoints are finite (FPB comparators); "cannot insert
  breakpoint" in GDB means the pool is exhausted — delete some or let the
  debugger fall back to RAM soft breakpoints.
- Debug access can keep the device from entering low-power states;
  power-consumption numbers measured with the probe attached are invalid.
