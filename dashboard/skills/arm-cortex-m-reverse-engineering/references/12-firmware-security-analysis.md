# 12 — Firmware security analysis

## Scope

Perform security analysis only on firmware and systems the user is
authorized to examine. Focus on identifying protections, weaknesses,
impact and remediation. Preserve production devices and data.

## Secure boot

Investigate boot chain, image headers, hash/signature validation,
trust anchors, public key storage, image selection, recovery paths
and whether verification is mandatory on every boot.

Do not infer secure boot from a cryptographic routine alone. Trace
whether the result gates execution.

## Firmware update

Identify update entry points, transport, image reception, validation,
version checks, Flash programming, rollback controls and recovery.
Document authentication and integrity checks separately.

## Memory and privilege protection

Investigate MPU setup, SAU configuration, Secure/Non-secure attribution,
privilege transitions, stack protections, peripheral access controls
and debug restrictions. Consult `arm-cortex-m` for architectural
MPU/TrustZone details.

For deriving effective memory permissions and separating CPU access from
debug-port access, see
[memory protection analysis](../../arm-cortex-m-memory-analysis/references/08-memory-protection.md).

## Sensitive data

Search for embedded credentials, cryptographic keys, certificates,
device identifiers, provisioning data and debug secrets. Distinguish
actual secrets from public keys, test vectors, dummy values and samples.

Do not reproduce recovered credentials in reports. Redact sensitive
values and identify their location and handling instead.

## Vulnerability assessment

For each potential finding, document:

- Affected function/address/component.
- Preconditions.
- Evidence and reproducibility.
- Potential impact.
- Confidence.
- Recommended remediation.

Distinguish confirmed vulnerabilities from design weaknesses and
unvalidated suspicions. Do not attempt unauthorized access to external
systems or modify production firmware without authorization.

## Security architecture summary

Describe the boot trust chain, update trust model, key handling,
memory boundaries, debug exposure and recovery behavior. State which
properties could not be verified.
