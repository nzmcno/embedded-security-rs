# embedded-sec-coap-policy

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free validation of CoAP-over-UDP datagrams (RFC 7252) that an
operator is authorized to inspect, including Observe (RFC 7641), block-wise
transfer (RFC 7959) and OSCORE option presence (RFC 8613). It reports message
format errors, protocol rule violations and findings under an explicit
caller-supplied policy (object security required, proxy use, expected host,
multicast metadata, size limits, Observe registration limits). Receive-only and
offline: it never sends, proxies or decrypts anything.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| *(none)* | — | The crate has no Cargo features and no runtime dependencies. |

## Example

```rust,ignore
use embedded_sec_coap_policy::{
    assess_message, parse_message, validate_message, CoapPolicy, FindingKind, Findings,
    MessageContext,
};

// CON GET /temp (0x40 0x01, message id 0x1234, Uri-Path option 0xB4 "temp").
let datagram = [0x40, 0x01, 0x12, 0x34, 0xB4, b't', b'e', b'm', b'p'];
let msg = parse_message(&datagram)?;
let mut findings: Findings<16> = Findings::new();
validate_message(&msg, &mut findings);
let policy = CoapPolicy::new().with_required_oscore(true);
assess_message(&msg, &MessageContext::new(false), &policy, &mut findings);
assert!(findings.contains(FindingKind::MissingOscore));
```

Stateful use: `CoapMonitor::inspect` adds counters and Observe registration
accounting. See `examples/datagram_audit.rs`.

## What is checked

Message format errors (`Error`, RFC 7252 §3): truncation, version ≠ 1, token
length 9–15, option delta/length nibble 15 outside the payload marker, option
number above 65 535, payload marker followed by an empty payload.

Violations (`Violation`): reserved code classes (1, 3, 6, 7), Empty messages with
token/options/payload (§4.1), RST not Empty and ACK carrying a request (§4.2), NON
Empty (§4.3), reserved option numbers (§12.2), unknown critical options (§5.4.1),
repeated non-repeatable options (§5.4.5), value lengths outside the registry range
(§5.4.3, §5.10), invalid UTF-8 in string options, Block SZX 7 (RFC 7959 §2.2).

Elective options (even numbers, §5.4.6): RFC 7252 §5.4.5 (supernumerary
occurrences) and §5.4.3 (length outside the defined range) say such an
occurrence "MUST be treated like an unrecognized option", and unrecognized
elective options are silently ignored (§5.4.1). By default the crate follows
this: a repeated or wrong-length elective occurrence is recorded as an
Info-level `FindingKind::IgnoredElectiveOption(Violation)`, is not counted as a
violation, and its value is not checked further. Set
`CoapPolicy::strict_elective_options = true` (or
`.with_strict_elective_options(true)`) and call `validate_message_with_policy`
(the monitor reads the policy) to report them as `ProtocolViolation`s instead,
for strict conformance audits. Critical options are always violations.

Policy findings (`FindingKind`): missing OSCORE option when required (High),
Proxy-Uri/Proxy-Scheme, Uri-Host mismatch, Confirmable request to a multicast
destination (§8.1, caller metadata), block size and transfer size above limits,
active Observe registrations above a limit.

Option properties derived from the number (§5.4.6): `is_critical`, `is_unsafe`,
`is_no_cache_key`; registry: `OptionKind::definition()`.

## Resource use (estimates, not measurements)

- No heap, no recursion; work bounded by datagram length (each option ≥ 1 byte).
- `Message`: header + three slices (~40 bytes on 32-bit targets).
- `Findings<N>`: about `N × 12–16` bytes. `CoapMonitor`: about 64 bytes.

## Limitations and unsupported cases

- CoAP over TCP/TLS/WebSockets (RFC 8323) is out of scope; class 7 is reported as reserved.
- OSCORE is only checked for presence; the option value and payload are not
  interpreted (no cryptography).
- Observe accounting counts registrations/deregistrations without token tracking
  (re-registrations are counted again).
- Option semantics that depend on request vs. response (e.g. Location-* in a
  request) and Content-Format payload validity are not checked.
- Uint values with leading zero bytes ("SHOULD be minimal") are accepted.
- Unknown elective options are silently accepted, as the RFC requires.
- §5.4.3 words the length rule for requests only; the crate applies the same
  elective/critical treatment to responses (documented choice).
- `CoapMonitor` Observe accounting reads the first Observe option's value even
  if its length is outside 0–3 bytes (a conforming server would ignore it).

## Reused crates vs. new code

All code is new (no runtime dependencies). Reviewed: coap-lite (needs alloc),
coap-message / coap-message-utils (trait interfaces), coap-numbers (constants),
minicoap (zero-copy view with one error and no option registry checks; would add
a proc-macro dependency), coap-zero (non-standard OLFL-1.3 license). Details in
`docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
