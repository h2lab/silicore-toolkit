---
name: secure-review
description: >
  Review embedded product security evidence, document non-cryptographic
  weaknesses and propose corrective actions and regression tests. Use for
  source, ELF, firmware or target configuration reviews alongside auditor.
---

# Evidence-led security review

Read all pages before applying this checklist. If `skill_load` is truncated,
continue with explicit line offsets and small page sizes; do not silently omit
confidence gates or corrective handoff at the end of the skill.

Use this skill with `auditor`. The goal is to help the product owner fix and
verify security issues, not to assume that a suspicious pattern is exploitable.
Respect tool policies and approved scope. Target execution, modification,
acquisition and disclosure still require the existing approvals.

## References

- [OWASP IoT project](https://owasp.org/www-project-internet-of-things/):
  use its IoT testing and verification resources to select relevant review
  topics. Cite the exact version and section actually consulted.
- [NIST SP 800-218 SSDF 1.1](https://csrc.nist.gov/pubs/sp/800/218/final):
  use the secure development and vulnerability response practices as process
  guidance, not as evidence of product compliance.
- [NISTIR 8259A](https://csrc.nist.gov/pubs/ir/8259/a/final): use the device
  capability baseline to structure product requirements.
- [OWASP IoT Top 10, 2018 archive](https://archive.owasp.org/index.php/OWASP_Internet_of_Things_Project#IoT_Top_10):
  use the 2018 identifiers below as topic pointers, not a current certification.
- [OWASP ISTG source and checklists](https://github.com/OWASP/owasp-istg):
  consult the relevant component catalog, especially firmware, memory, data
  exchange, internal and physical interfaces. Pin the consulted revision and
  test-case identifier in the session; do not invent an ISTG test ID.

Do not assert a framework mapping without checking the relevant source. These
are starting points, not a complete certification checklist.

This is an independently written Silicore review checklist, not a reproduction
of the OWASP guides. The topic associations below are indicative. Cryptographic
implementation assessment, fault injection and side-channel analysis are out
of scope; report those exclusions, not a pass for the affected OWASP topics.

## Input-dependent investigation

Before evaluating weaknesses, build an evidence inventory per component:
image ID and digest representation, capture ranges and gaps, provider result
revision, architecture, entry points, known functions/calls/basic blocks,
unresolved references, optional ELF/DWARF and source access, target context.
Do not mix addresses from different builds or use an ELF hash as a dump hash.

- **Sources:** use bounded `glob`, `grep`, `read` and project tools when offered.
  Search for entry points and risky operations, then inspect their callers,
  checks, capacities, error handling and cleanup. Search matches are leads,
  not findings. A source file may not be compiled into this build.
- **ELF:** use offered ELF inspection and function investigation tools; trace
  symbols, disassembly, call edges and DWARF locations. Check the real
  implementation, not just imports or names. Optimized/inlined code and missing
  symbols require explicit limits. Correlate with the verified reverse result;
  a source basename match is not build provenance.
- **Dump only:** first require completed reverse consolidation for the exact
  captured image. Inspect functions, instructions, calls, block successors,
  memory references and unresolved/indirect coverage through offered firmware
  evidence tools. Never fabricate source names, types or arguments. Constants
  can be data rather than code; reconstructed arguments are assumptions.
  If consolidation is missing, recommend it and stop vulnerability conclusions.
- **Connected target:** runtime register/configuration observations corroborate
  static evidence only for the recorded context and time. A static MMIO match
  does not prove an access executed, nor a protection was enabled.
  `firmware_identity_check`, if offered and approved, proves only its compared
  regions; partial/divergent identity limits deployment conclusions.

Never improvise unadvertised tool names. The operator's `audit product` commands
are not agent tools. Do not acquire memory, scan networks, change configuration,
reset, flash, fuzz live equipment or attempt physical access without separately
approved scope. Prefer bounded offline tests and non-destructive observations.

## IoT weakness checklist

For each applicable row, trace **input/entry -> trust boundary -> checks ->
operation -> error/recovery**. State the missing edge if the path is incomplete.
Use OWASP topic IDs as organizing references; evidence establishes the issue.

| Topic pointers | What to investigate | Evidence needed and corrective direction |
| --- | --- | --- |
| I1, I9: provisioning and account defaults | Shared/fixed credentials, factory accounts, fallback login, recovery access, missing rotation or lockout | Trace authentication decisions and production provisioning. A string alone is not an active credential. Prefer per-device provisioning, disabled test accounts, bounded attempts and safe recovery; never expose credential values. |
| I2, I3: services and commands | Unnecessary listeners, UART/BLE/MQTT/HTTP command handlers, privileged actions available before authorization | Establish enabled configuration and dispatch paths. Separate authentication from per-action authorization. Remove unused services; enforce permissions at handlers, not only the UI or transport entry. |
| I2, I3, I9: memory and input safety | Unbounded copies/formatting, packet/TLV lengths, index arithmetic, signed conversions, allocation-size overflow, truncation, missing terminators | Compare validated input length, destination capacity and actual operation across all paths. `memcpy`, `sprintf` or a missing import is not proof. Use checked arithmetic, explicit lengths, consistent bounds and rejection before side effects. |
| I2, I3: parser and interpreter boundaries | Command construction, format strings, path traversal, archive extraction, configuration parsing, cross-origin or object-level access in management APIs | Show untrusted data reaches an interpreter/path/privileged object without the required constraint. Prefer structured APIs, canonical constrained paths, fixed format strings and authorization per object. Cloud/mobile components remain unverified if absent. |
| I2, I8: availability and resource limits | Unbounded loops/queues/retries, allocation under attacker control, blocking handlers, watchdog starvation, persistent-storage exhaustion | Trace maximum work and cleanup for malformed/repeated input. Add bounded work, quotas, timeouts/backoff and recovery. A watchdog alone does not demonstrate safe availability. |
| I3, I8, I9: privilege and isolation | Global authorization flags, insecure task/driver boundaries, permissive MPU/SAU settings, writable executable memory, unchecked peripheral requests | Combine source/reverse checks with target configuration where permitted. Check least privilege and protected transitions; peripheral names or SVD addresses do not prove a protection bypass. |
| I4: boot, update and recovery policy | Validation bypass on error/recovery paths, unchecked image sizes/addresses, downgrade policy, incomplete writes, metadata/image mismatch | Trace acceptance before activation and all failure paths. Require bounded parsing, authorized updates, version policy, atomic activation and tested recovery. Cryptographic verification internals are excluded, not assumed correct. |
| I5: dependencies | Old components, unsupported libraries, optional vulnerable features, stale build declarations | Establish exact component version/configuration and affected reachable functionality. Confirm advisories and patched versions using approved references. A version string or CVE match alone is not applicability proof; upgrade/backport and regression-test. |
| I6, I7: data lifecycle | Sensitive logs, readable configuration/dumps, excessive collection, retained personal data, broad storage permissions | Identify data purpose, access path, retention and reset behavior without reproducing sensitive content. Minimize data, restrict access, redact logs and verify erasure; transport/storage cryptography remains excluded. |
| I8: lifecycle management | Missing inventory/update owner, unverifiable production state, incomplete logging, rollback/recovery operations without authorization | Correlate documented procedure with implementation/configuration. Provide version inventory, auditable changes and controlled recovery; documentary absence is a gap, not proof of an exploitable defect. |
| I9, I10: production and physical interfaces | Debug/test modes, maintenance consoles, unrestricted bootloader, exposed internal buses, mutable security option settings | Require observed production state and authorized access assumptions. Disable or control debug/test functions, lock configuration and document servicing. Do not infer physical exploitability from an address or board label. |

Also inspect use-after-free/double release, ownership errors, uninitialized data,
ISR/task races, check-then-use changes, unchecked return values and fail-open
error branches where the discovered path justifies them. Account for interrupt
masking, locking, upstream validation and dead code as competing explanations.
Do not turn every suspicious pattern into a vulnerability.

## Evidence and confidence gates

1. Record the precise claim, prerequisite and affected component/release.
2. Cite the input source, relevant function/instruction or source lines,
   validating branch, operation, error path and optional register observation.
   Keep multiple evidence IDs when corroboration spans categories.
3. Try to disprove the claim: upstream checks, disabled feature, inaccessible
   interface, different compiled code, bounded capacity, privilege isolation.
4. Mark **hypothesis** when identity/path/checks are missing; **probable** when a
   coherent path is supported but an important prerequisite is unvalidated.
   Only the human auditor records **confirmed**, with supporting validation.
5. Explain confidence independently of severity: high needs direct coherent
   evidence for the exact claim; medium has partial corroboration; low has
   indirect or conflicting evidence. Confidence never authorizes a decision.

Without runtime identity, a supported static issue can be reported for the
artifact, but not automatically for the deployed device. Without source, do
not prescribe exact source edits as if the recovered pseudocode were original.

## Corrective handoff and regression

Return: **component/release | requirement | OWASP topic and consulted revision |
evidence IDs and locations | path and prerequisites | observation |
classification/confidence with rationale | impact/severity rationale |
counter-evidence and gaps | corrective action | regression test**.

Propose minimal root-cause changes. For bounds/parser concerns, test valid
input, zero/max/max+1 lengths, truncation, arithmetic boundaries and clean error
handling; for authorization, test authorized and unauthorized roles, alternate
entry points and recovery; for updates, test rejection and interrupted recovery
on an approved bench. Never supply live attack payloads or destructive tests.
Specify the expected rejection/recovery and absence of unauthorized side
effects, not just "test passes".

Trace corrections to new source/build/image evidence and the original finding.
Re-run relevant tests; compare the new artifact with the target only through
approved identity checks. A patch, successful build or new hash does not close
a finding. The human reviewer decides after reviewing regression evidence.

## Review workflow

1. Establish the component, release, interfaces, assumptions and available
   inputs. Identify missing source, binaries, symbols or deployment identity.
2. Select relevant review topics: input length and bounds checks; error handling;
   authentication and authorization policy; debug-interface configuration;
   update workflow and recovery; least privilege; and secure defaults.
3. Use authorized evidence tools already offered by the harness. For source,
   cite the file and lines; for binary analysis, identify the exact image,
   analysis revision, function and instruction; for hardware, identify the
   observation, target context and register. A static SVD association is not
   evidence that the hardware access ran.
4. Report observations separately from interpretations. Include competing
   explanations and prerequisites. A name match or inaccessible evidence
   alone never proves a defect.
5. For each supported concern, propose a remediation appropriate to the
   component and a safe regression test covering normal input, boundary
   conditions and failure behavior. State when source or hardware validation
   is needed. Avoid recommending a change that silently removes checks.
6. Cite applicable published guidance, distinguish a policy gap from a
   verified implementation defect and give confidence with rationale.

The operator can attach verified instructions using
`audit product attach instruction IMAGE COMPONENT PROVIDER FUNCTION INSTRUCTION [SVD]`.
Use `audit_evidence` and `audit_propose` when available. Each proposal must cite
a current evidence ID, impact, limitations and a corrective action. A draft
does not validate a defect or update the human finding. The operator records
the decision and reviews the fix and regression results in the audit journal.
Reassess after new evidence is attached; stale conclusions are not current.
Use optional `supporting_evidence_ids` (decimal strings) on `audit_propose`
for corroboration. Include impact, remedy and test expectations in `proposal`,
and path, prerequisites, counter-evidence and confidence reasoning in `rationale`;
keep both within tool limits, splitting investigations rather than truncating
proof into a misleading claim. For an operator-supplied finding ID, use
`audit_observation` when offered; it returns bounded historical metadata,
not full source or proof contents. Seek missing evidence through authorized
tools. It does not create, confirm or close findings.
