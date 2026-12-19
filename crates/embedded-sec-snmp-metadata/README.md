# embedded-sec-snmp-metadata

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Read-only, allocation-free extraction of security-relevant metadata from SNMP
messages that an authorized sensor or fixture *supplies* (one BER-encoded
message per UDP datagram): version, community **length** and whether the
community equals a caller-supplied known-default string (constant-time, the
bytes are never stored), PDU type, request-id, error-status/index, GetBulk
parameters, requested OIDs, SNMPv3 msgFlags, security model, USM user-name
length and engine-ID format. A policy layer produces typed findings and a tally
accumulates distributions such as error-status counts. For defensive
diagnostics only: it never sends SNMP, never verifies or decrypts SNMPv3 and
never guesses credentials.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, currently no effect |
| `std` | no | implies `alloc`; reserved, currently no effect |

## Example

```rust,ignore
use embedded_sec_snmp_metadata::{assess, Limits, Message, ParseOptions, Policy, Tally};

const KNOWN_DEFAULTS: &[&[u8]] = &[b"public", b"private"];
let options = ParseOptions::new(Limits::DEFAULT).with_known_default_communities(KNOWN_DEFAULTS);

// One-shot findings.
for finding in assess(datagram, &options, &Policy::DEFAULT).iter() {
    // finding.code() e.g. "snmp.known_default_community", finding.severity(), Display
}

// Metadata view.
if let Ok(message) = Message::parse(datagram, &options) {
    if let Some(pdu) = message.pdu() {
        for binding in pdu.varbinds() {
            let binding = binding?;
            let mut text = [0u8; 128];
            let n = binding.name().write_dotted(&mut text)?; // "1.3.6.1.2.1.1.1.0"
        }
    }
}

// Distributions across many messages.
let mut tally = Tally::new();
tally.observe_result(&Message::parse(datagram, &options));
```

See `examples/inspect.rs`.

## Findings

| Code | Severity | Meaning |
|---|---|---|
| `snmp.malformed` | Low | not well-formed BER/SNMP (carries the `Error`) |
| `snmp.unknown_version` | Info | version not 0/1/3; not interpreted |
| `snmp.community_authentication` | Medium | v1/v2c cleartext community authentication |
| `snmp.known_default_community` | High | community equals a caller-supplied known-default string |
| `snmp.pdu_not_valid_for_version` | Low | e.g. GetBulk in v1, v1 Trap in v2c |
| `snmp.set_request` | Medium | write operation observed |
| `snmp.error_status` | Info | non-zero error-status (policy switch) |
| `snmp.bulk_repetitions_above_limit` | Low | GetBulk max-repetitions above policy (amplification-related observation) |
| `snmp.v3_no_auth_no_priv` | Medium (Info for discovery) | no authentication or privacy |
| `snmp.v3_auth_no_priv` | Low | authenticated, not encrypted |
| `snmp.v3_priv_without_auth` | Medium | invalid flag combination |
| `snmp.v3_privacy_mismatch` | Medium | privFlag does not match plaintext/encrypted `msgData` |

Severities are this crate's documented judgement; callers may re-rank.

## Resource use (estimates, not measurements)

- No heap. Stack: `Message` ≈ 200–300 bytes, `Findings` ≈ 8 × 32 bytes,
  `Tally` = 33 × 4 bytes. Parser frames are flat (no recursion).
- Work is O(message length); `Message::parse` validates each varbind once and
  `VarBindList::iter` decodes again lazily (≤ 2 passes).
- Limits (`Limits::DEFAULT`): 65 507-byte messages, 128 varbinds, 128 OID arcs;
  BER depth 8, ≤ 4 length octets, INTEGER ≤ 8 octets.

## Limitations and unsupported cases

- Single-octet tags only; constructed OCTET STRINGs are rejected (RFC 3417 §8
  requires primitive encodings).
- Counter32/Gauge32/TimeTicks values encoded as negative (seen from some buggy
  agents) are rejected as `ValueOutOfRange` rather than reinterpreted.
- Unknown versions: only the version is decoded; the rest is not validated.
- SNMPv3: no authentication check, no decryption, no engine time window check.
  Non-USM security parameters are reported by length only.
- SNMP over TCP/TLS/DTLS framing is not handled.
- `ber::MAX_DEPTH` (8) is above the deepest SNMP structure (5), so
  `Error::DepthExceeded` is defensive and not reachable from `Message::parse`.
- Variable-binding OCTET STRING / Opaque / IpAddress values are reported by
  length/presence only, by design.

## Reused crates vs. new code

- Reused: `subtle` (constant-time equality, BSD-3-Clause).
- New: BER subset reader, SNMP framing, metadata model, findings, tally.
  Existing SNMP crates (`snmp-parser`, `rasn-snmp`, `snmp`, `csnmp`, ...) need
  std and/or heap and keep the community as plain data; see
  `../../specifications/snmp-metadata.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
