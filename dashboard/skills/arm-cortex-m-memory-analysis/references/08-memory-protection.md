# 08 — Memory protection analysis

## Objective

Establish what is *configured* to be accessible, by whom, and verify it
independently from what is *observed* to be accessible.

Protection analysis has three separate questions. Never merge them:

1. What do MPU/SAU/IDAU and privilege state permit the CPU to do?
2. What can the debug port access (which bypasses the MPU and has its
   own security gating)?
3. What accesses were actually observed?

A successful debugger read proves nothing about CPU-side permissions.
A failed read proves access failed, not that protection caused it
(bus error, powered-down domain and unimplemented addresses fail too).

## Configuration inventory

Collect on a stopped target, via SVD-aware access where possible:

| Item | Location | Notes |
|---|---|---|
| Privilege/stack state | CONTROL, IPSR | nPRIV, SPSEL |
| MPU present/type | MPU_TYPE (0xE000ED90) | region count; 0 = no MPU |
| MPU enable state | MPU_CTRL | ENABLE, PRIVDEFENA, HFNMIENA |
| MPU regions | RBAR/RASR (PMSAv7) or RBAR/RLAR+MAIR (PMSAv8) | iterate via RNR |
| SAU state | SAU_CTRL, SAU_TYPE, SAU regions | v8-M Security Extension only |
| IDAU | fixed by silicon vendor | documentation, not registers |
| Fault enables | SHCSR | MemManage/BusFault/UsageFault enabled? |

PMSAv7 vs PMSAv8 region semantics (encoding, overlap rules, attribute
indirection) are summarized in `arm-cortex-m` `06-memory-system.md`;
TrustZone attribution architecture in its `10-trustzone-and-security.md`.

Decode each region into: base, limit, privileged/unprivileged AP, XN,
memory attributes, enabled state. Then derive the *effective* policy,
accounting for PRIVDEFENA (background map for privileged code) and, on
PMSAv8, the no-overlap rule.

## Deriving the access matrix

Produce, per memory-map region:

| Region | Priv R/W/X | Unpriv R/W/X | Secure-only | Attribution source | Verified by |
|---|---|---|---|---|---|

"Verified by" distinguishes: configuration decode only, documented IDAU,
observed fault behavior, or observed permitted access. Configuration
decode alone yields at most HIGH confidence — errata, vendor firewall
peripherals (flash firewalls, GTZC-style controllers, PPC/MPC blocks)
and cache effects can modify effective behavior.

## TrustZone specifics (v8-M)

- Effective security attribution = combination of SAU and IDAU; the more
  restrictive wins. The same physical memory may appear at S and NS
  alias addresses (`03-memory-regions-and-aliases.md`).
- From the Non-secure side, Secure memory is not merely protected — it
  is architecturally invisible; probes fault or RAZ depending on bus.
- Debug access to Secure state is gated by DAUTHSTATUS and vendor debug
  authentication, not by the SAU. Report debug-visibility separately.
- `secscan audit [<output.json>]` collects security-relevant
  configuration through the toolkit's diagnostic runtime; prefer it over
  manual register walks, then `secscan report <report.json>
  [--html <output.html>]` for rendering.

## Verifying protection empirically

Empirical verification means *provoking* a fault, which modifies target
state. Only with explicit approval, and never during a diagnostic-only
investigation:

- Execute a bounded access from the target's context (not the debug
  port) and observe the expected MemManage/BusFault/SecureFault.
- Record the fault status registers as the evidence
  (`11-memory-fault-diagnostics.md`).

Otherwise, state clearly that protection status is derived from
configuration, not demonstrated.

## Common findings

- MPU present but never enabled, or enabled with PRIVDEFENA making it
  advisory for privileged code.
- All code running privileged, making unprivileged AP settings moot.
- Stack guard regions absent (`05-stack-analysis.md`).
- RAM regions left executable (no XN) — relevant to exploitability.
- Peripheral space accessible unprivileged.
- SAU unconfigured on a TrustZone part (everything Secure) or
  all-NS "TrustZone unused" configurations.

## Next steps

Load `11-memory-fault-diagnostics.md` to interpret protection faults, or
`12-rtos-memory-analysis.md` for per-task isolation assessment.
