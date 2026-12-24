---
name: audit-report
description: >
  Prepare an evidence-led draft evaluation report for a selected named project and active
  audit dossier, then generate a private PDF for human review.
---

# Evaluation report

Write report narratives in English, regardless of the conversation language. Load this skill
before preparing a report. A named project,
an active recorded audit and `audit product share tools` are required. If a tool is absent,
ask the operator to configure these prerequisites; never bypass the local policy.

1. Use `project_details` to inspect the project identity, declared components and selected
   threat model, reading every relevant page. Distinguish the declared product version from
   the named audit project's version. Branch names are not immutable commits; transferred
   artifacts do not prove the running target identity. Explain the recorded trust and attacker
   control assumptions separately, without treating them as observations or propagating them
   to related elements.
2. Ask the operator for the report version and the exact model version or revision. Never
   infer a revision from a model alias. If unavailable, record "not disclosed"; if the
   provider configuration does not identify a model, ask for its reference as well.
   Call `report_prepare` with approval. It freezes
   the project, product journal revision, selected threat model and active audit event boundary.
   Record its snapshot ID and explain any missing information. The selected threat model is
   an assumption and is not automatically bound to the audit.
3. Use `report_snapshot` to read the frozen identity, target, components and threat model,
   including all relevant pages, before composing descriptions. Do not rely on earlier project
   pages if the model changed before the snapshot. Identify the equipment from recorded
   observations or ask the auditor for its physical label. Pass an operator-supplied label
   as `equipment`; do not infer it from the SVD device name or project configuration.
4. Call `report_generate` with that snapshot ID and the chosen version, subject to approval.
   The version must be new. The tool stores a PDF and a JSON manifest privately in the project.
   Optionally provide concise English `narrative`, `product_narrative` and `threat_narrative`
   to make the introduction, product description and threat model clear to a human reader.
   List their snapshot sources in `sources` (project, product, audit or threat_model); the
   product and threat descriptions require project and threat_model respectively. Include
   only observations supported by those sections; explicitly note uncertainty and cite
   specific component or element IDs where applicable. The report states that it was produced
   with LLM assistance and identifies the provider, model reference and version with their
   provenance. Do not claim generation succeeded until the tool returns success.
5. Present both paths. Chapters 1 and 2 contain recorded identification and explicit gaps;
   later chapters are placeholders.
   Do not invent documents, authors, findings, test results, compliance or certification.

Use `report_context` with a report version to reload paginated historical identity,
components, artifacts, audit events, product records or the selected threat model and its
paginated components, tasks and elements. This
works after the original audit is closed. It does not reactivate the target or source access.
The full private manifest preserves the captured context even if an individual tool result
is too large to disclose.

The report snapshot is immutable: later audit events do not change it. Prepare a new snapshot
and use a new report version when updated data are needed. Neither tool approves the content
or makes an audit decision. Avoid disclosing reports outside the authorized local environment.
