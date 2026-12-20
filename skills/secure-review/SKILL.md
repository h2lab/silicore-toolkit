---
name: secure-review
description: >
  Review embedded product security evidence, document non-cryptographic
  weaknesses and propose corrective actions and regression tests. Use for
  source, ELF, firmware or target configuration reviews alongside auditor.
---

# Evidence-led security review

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

Do not assert a framework mapping without checking the relevant source. These
are starting points, not a complete certification checklist.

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
