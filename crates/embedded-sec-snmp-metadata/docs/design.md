# Design

## Problem

Extract security-relevant metadata from supplied SNMP messages on no-heap
devices, classify malformations precisely, and evaluate an explicit policy —
without ever retaining the cleartext community string. Full specification:
`../../../specifications/snmp-metadata.md`.

## Non-goals

No transmission, no agent/manager behaviour, no SNMPv3 authentication or
decryption, no credential recovery, no MIB resolution, no message encoding.

## Evidence of gap (links, date checked)

Checked 2026-12-19: `snmp-parser` 0.11.0 (std, `Vec`, community as `&str`),
`rasn-snmp` 0.30.0 (alloc), `snmp` 0.2.2 (std/UdpSocket), `snmp-min` 0.1.0
(heap, v1/v2c), `packet-dissector-snmp` 0.6.3 (heap), `csnmp` 0.6.0 (tokio),
`snmpify` 0.2.0 (tokio by default). URLs in the specification. Negative search
results are not proof of absence.

## Public API

| Item | Role |
|---|---|
| `ber::{read_tlv, decode_i64, decode_u64, decode_u32, Tlv, MAX_DEPTH, tag}` | bounded BER subset |
| `Limits`, `ParseOptions` | resource limits and known-default community list |
| `Message::parse` → `Message` | metadata view: `version`, `community`, `v3`, `pdu` |
| `CommunityInfo` | `len`, `matches_known_default` only |
| `V3Info`, `MsgFlags`, `SecurityLevel`, `SecurityModel`, `UsmInfo`, `EngineId`, `EngineIdFormat`, `ScopedPduInfo` | v3 header metadata |
| `Pdu`, `PduType`, `PduFields`, `ErrorStatus`, `GenericTrap` | PDU metadata |
| `VarBindList`, `VarBinds`, `VarBind`, `Value`, `Oid`, `Arcs` | bindings, lazily iterated |
| `Policy`, `Finding`, `Findings`, `Severity`, `evaluate`, `assess` | policy layer |
| `Tally` | saturating counters across messages |

## Input/output formats

Paraphrased from RFC 1157 §4, RFC 1901 §3, RFC 3412 §6, RFC 3414 §2.4,
RFC 3416 §3, RFC 3417 §8, RFC 3411 §5, RFC 2578 §7.1, X.690 §8.1/§8.3/§8.19.

Parsing flow (each arrow is one `Reader::child` level):

```text
SEQUENCE message (1)
 ├─ INTEGER version
 ├─ v1/v2c: OCTET STRING community → constant-time compare → (len, bool); bytes dropped
 │          PDU (2) → request-id, error-status/non-repeaters, error-index/max-repetitions
 │                    | v1 Trap: enterprise, agent-addr(4, not kept), generic, specific, time-stamp
 │                  → VarBindList SEQUENCE (3) → VarBind SEQUENCE (4) → OID, value
 └─ v3: msgGlobalData SEQUENCE (2) → msgID, msgMaxSize, msgFlags(1 octet), msgSecurityModel
        msgSecurityParameters OCTET STRING → if USM: child reader (2) → SEQUENCE (3)
        msgData: ScopedPDU SEQUENCE (2) → contextEngineID, contextName, PDU (3) → list (4) → varbind (5)
               | encryptedPDU OCTET STRING (length only)
```

`Evidence` of the community comparison: `subtle::ConstantTimeEq for [u8]`
compares every candidate; results are OR-ed into a `Choice` without early exit.

## Invariants

- No community, user-name, auth/priv parameter bytes stored anywhere.
- `EngineId` Debug shows `len` and `format` only; `Tlv` Debug shows tag and length.
- No panics: all slicing via `split_first`, `split_at_checked`, `get`,
  `first_chunk`; arithmetic checked or saturating; loops bounded by input.
- No recursion; explicit depth counter ≤ `MAX_DEPTH`.
- A parsed `Message` has validated all varbinds; `VarBinds` is fused after an error.

## Resource limits (estimates)

See README. No heap; flat stack frames; O(n) work with ≤ 2 passes over varbinds.

## Error model

`Error` is a `Copy` enum without payload bytes (`#[non_exhaustive]`,
`Display`, `core::error::Error`). Unknown code points (version, PDU tag,
error-status, generic-trap, security model, value tag, engine-ID format) map to
`Unknown`/`Reserved` variants rather than errors where the structure allows.

## Dependencies and features

`subtle` 2.5+ (`default-features = false`), chosen as the established
constant-time comparison crate (RustCrypto/dalek ecosystem). MSRV of `subtle`
2.6.1 (edition 2018) is below 1.81. Features `alloc`/`std` are reserved.
No dependency on other packages in this repository.

## Threat model

Adversarial datagrams: deep nesting, huge declared lengths, indefinite lengths,
oversized integers, OID overflow, varbind floods, trailing bytes → bounded typed
errors. Secret leakage via `Debug`/`Display`/findings → impossible by
construction (no storage). Timing of community comparison → constant time per
equal-length candidate. Callers own the input buffer and should zeroize it if
their threat model requires.

## Open questions

- Whether to offer a lenient mode for negative Counter32 encodings from buggy
  agents (currently rejected).
- Whether `msgMaxSize < 484` (RFC 3412 lower bound) should become a finding.
- Severity calibration is a judgement and may need operator review.
