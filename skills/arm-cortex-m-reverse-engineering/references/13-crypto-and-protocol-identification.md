# 13 — Cryptographic and protocol identification

## Objective

Identify communication framing, parser/dispatcher logic and cryptographic
building blocks from code and data-flow evidence.

## Interface identification

Correlate software routines with UART, SPI, I2C, USB, CAN, Ethernet or
wireless peripherals. Use peripheral configuration and MMIO evidence
from `08-peripheral-reverse-engineering.md`.

## Protocol framing

Search for synchronization markers, magic values, length fields, command
IDs, sequence counters, checksums, CRCs, payload buffers and timeout
logic. Determine byte order and field widths from actual loads, stores
and arithmetic.

## Parser reconstruction

Trace receive buffer creation, frame boundary detection, length checking,
validation, dispatch, response generation and error handling. Identify
bounds checks and malformed-frame paths. Treat a constant as a protocol
identifier only when its use supports that interpretation.

## State machines

Map protocol states, transitions, retries, authentication stages and
timeout behavior. Correlate transitions with task/interrupt context
where relevant.

## Cryptographic identification

Potential primitives include AES, SHA families, HMAC, CRCs, public-key
algorithms, random number generators and key derivation. Look for
recognized constants, tables, instruction/data patterns, library
signatures and hardware accelerator accesses.

Distinguish a primitive implementation from its protocol wrapper and
from actual security use. A hash routine does not prove authenticated
boot; a public key does not prove signature verification gates execution.

## Keys and secrets

Avoid printing key material or credentials. Record whether key material
appears embedded, derived, provisioned or fetched from hardware, and
redact actual values from reports.

## Deliverables

- Interface and transport map.
- Candidate frame format.
- Parser and dispatcher functions.
- State machine.
- Candidate cryptographic primitives and evidence.
- Confidence and unresolved protocol fields.
