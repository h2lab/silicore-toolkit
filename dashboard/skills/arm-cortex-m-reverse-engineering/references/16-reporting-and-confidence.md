# 16 — Reporting and confidence

## Objective

Produce a clear, reproducible report that distinguishes observation,
interpretation and speculation.

## Confidence scale

- **CONFIRMED** — directly supported by executable code, runtime evidence
  or authoritative device documentation.
- **HIGH** — supported by multiple independent observations.
- **MEDIUM** — supported by a recognizable pattern or partial evidence.
- **LOW** — plausible but insufficiently validated.
- **UNKNOWN** — insufficient evidence.

Explain why each important conclusion receives its confidence level.
Do not use a confidence label as a substitute for evidence.

## Investigation metadata

Record:

- Target and MCU.
- Cortex-M core/profile.
- Firmware format, version and hash.
- Debug probe/backend.
- Tool names and versions.
- SVD/device documentation version.
- Investigation date and constraints.

## Report structure

### 1. Executive summary

State what was analyzed, principal findings, limitations and remaining
questions.

### 2. Inputs and environment

Identify files, hashes, target, tools, versions and debug conditions.
A file hash proves artifact integrity, not that the target runs it; when
a target was connected, include the `firmware_identity_check` verdict and
the regions it actually compared.

### 3. Memory map

| Start | End | Classification | Purpose | Evidence | Confidence |
|---|---|---|---|---|---|

### 4. Boot and startup

Describe vector table, reset path, data initialization, bootloader
transitions and application entry where established.

### 5. Software architecture

Describe functions, call relationships, state machines, RTOS tasks and
important data structures.

### 6. Hardware interactions

Describe peripherals, MMIO accesses, register sequences, interrupts
and DMA relationships.

### 7. Runtime observations

Record breakpoints, watchpoints, register snapshots and state changes.
Distinguish observations from their interpretation.

### 8. Security observations

Describe boot verification, update security, key handling, memory
protection and debug exposure when in scope.

### 9. Findings

For each finding include:

- ID and title.
- Affected address/function/component.
- Observation/evidence.
- Interpretation.
- Confidence.
- Potential impact.
- Recommended next step or remediation.

### 10. Limitations and unresolved questions

List missing evidence, unsupported tools, inaccessible regions,
ambiguous code and observations required to resolve them.

### 11. Reproduction

Include commands, relevant options, address ranges, target state and
any modifications. Redact secrets and credentials.

## Finding discipline

Separate:

- **Observation:** what was directly seen.
- **Interpretation:** what the observation likely means.
- **Hypothesis:** an explanation not yet validated.
- **Recommendation:** the next safe test or remediation.

Avoid statements such as "this is the UART driver" when evidence only
shows a candidate MMIO access. Prefer "candidate UART initialization
routine; HIGH confidence because..." and cite the evidence.

## Completion checklist

- [ ] Input and target identified.
- [ ] Architecture known or explicitly unknown.
- [ ] Memory map documented.
- [ ] Vector/startup investigated where applicable.
- [ ] Important functions and call relationships documented.
- [ ] Important data structures investigated.
- [ ] Peripheral interactions investigated.
- [ ] Interrupt/fault behavior investigated where relevant.
- [ ] RTOS identified or status unknown documented.
- [ ] Security mechanisms investigated when in scope.
- [ ] Findings have evidence and confidence.
- [ ] Limitations and unresolved questions listed.
- [ ] Target modifications and risky actions recorded.
- [ ] Investigation can be reproduced.

Not every item must be completed for every task. Mark items as
not applicable, unavailable or not investigated instead of guessing.
