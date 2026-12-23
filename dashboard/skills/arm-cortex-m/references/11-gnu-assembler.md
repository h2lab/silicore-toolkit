# 11 — GNU Assembler (arm-none-eabi-as / Clang integrated)

## Mandatory file prologue

```text
    .syntax unified         @ unified ARM/Thumb syntax — always
    .cpu    cortex-m4       @ or .arch armv7e-m
    .thumb                  @ Thumb state (synonym: .code 16 — avoid)
```

- **Always `.syntax unified`.** Divided (legacy) syntax changes mnemonic
  spelling (`ADD` vs `ADDS`) and is the root of many copy-paste failures.
- Comments: `@` or `//` to end of line, `/* ... */` blocks. `#` starts a
  comment at line-begin but marks immediates elsewhere (`MOVS r0, #1`);
  prefer `@` to avoid ambiguity.
- Files ending in `.S` (capital) go through the C preprocessor
  (`#include`, `#define`, `#ifdef`); `.s` files do not. Use `.S` for
  anything with configuration macros.

## Defining a function

```text
    .section .text.myfunc, "ax", %progbits
    .global  myfunc
    .type    myfunc, %function      @ ELF symbol type → bit 0 set in address
    .thumb_func                     @ required for GAS local/anon functions
    .align   1
myfunc:
    PUSH    {r4, lr}
    ...
    POP     {r4, pc}
    .size   myfunc, . - myfunc
```

- `.type %function` (or `.thumb_func` right before the label) is what makes
  the linker set bit 0 on the symbol's address. Omitting it produces a
  branch to an even address → INVSTATE HardFault when called from C.
- `.size` enables correct disassembly and gc-sections accounting.

## Common directives

| Directive | Purpose |
|---|---|
| `.global` / `.weak` | Symbol binding (weak = overridable default handler) |
| `.section name, "flags"` | `a` alloc, `w` writable, `x` executable |
| `.text`, `.data`, `.bss` | Canonical sections |
| `.align n` | Align to 2^n bytes (`.balign n` = n bytes — safer to read) |
| `.word`, `.short`/`.hword`, `.byte` | 32/16/8-bit data |
| `.ascii`, `.asciz` | Strings (asciz adds NUL) |
| `.space n, fill` | Reserve n bytes |
| `.equ sym, val` / `=` | Constants |
| `.ltorg` | Dump the pending literal pool here (see `04`) |
| `.if/.else/.endif`, `.macro/.endm`, `.rept` | Assembler-level metaprogramming |
| `.fpu fpv4-sp-d16` | Enable FP instruction acceptance |

## Labels

- Numeric local labels: `1:` referenced as `1b` (backward) / `1f`
  (forward) — ideal inside macros and inline asm to avoid collisions.
- `.L`-prefixed labels stay out of the symbol table.

## Vector table pattern

```text
    .section .isr_vector, "a", %progbits
    .word   _estack             @ initial MSP
    .word   Reset_Handler
    .word   NMI_Handler
    .word   HardFault_Handler
    ...
    .weak   NMI_Handler
    .thumb_set NMI_Handler, Default_Handler
```

- `.thumb_set` = `.set` + thumb function marking, standard for weak default
  handlers in vendor startup files.
- The linker script must KEEP this section:
  `KEEP(*(.isr_vector))` at the start of flash.

## Invocation and flags

```sh
arm-none-eabi-gcc -c -mcpu=cortex-m4 -mthumb \
    -mfpu=fpv4-sp-d16 -mfloat-abi=hard startup.S
```

- Always assemble through the compiler driver (handles preprocessing and
  EABI attributes). `-mcpu` governs which instructions are accepted —
  matching `01`/`14` availability.
- `-Wa,-adhlns=file.lst` emits a listing; `-g` keeps asm line debug info.

## Interworking notes

- Everything is Thumb on Cortex-M; `BX`/`BLX` still require bit 0 = 1 in
  the register. `BL label` and `B label` handle this automatically for
  properly-typed symbols.
- Loading a function address: `LDR r0, =myfunc` yields the address with
  bit 0 set **only if** the symbol is marked as a function (see above).

## Agent watchpoints

- HardFault on the first call into assembly = missing
  `.type ... %function` / `.thumb_func` (bit 0 clear). Check with
  `arm-none-eabi-nm`: function symbols should show odd addresses or `t/T`
  with the Thumb bit applied at link.
- "invalid instruction" / "selected processor does not support" = wrong
  `-mcpu`/`.cpu` for the instruction used; cross-check `14`.
- Literal pool overflow in a long handler: add `.ltorg` after an
  unconditional branch.
- `.align 2` means 4-byte alignment (power of two) on ARM — a frequent
  misreading; use `.balign 4` when in doubt.
- Forgetting `"ax"` flags on a custom code section produces a
  non-executable section silently placed in RAM by some linker scripts.
