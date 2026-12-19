# Specification: embedded-sec-coap-policy

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (later STATIC_REVIEWED, see `reports/agent-15.md`) |
| Validation | NOT_RUN |
| Owner | agent-15 |

## Problem

Constrained devices exchange CoAP (RFC 7252) over UDP. A defensive sensor or a
device auditing its own traffic needs to examine CoAP datagrams it has been
*given* and report:

1. Message format errors per RFC 7252 §3 (version, token length 9–15, reserved
   option delta/length nibble 15, option number overflow, payload marker followed
   by an empty payload, truncation).
2. Protocol rule violations checkable from one message: unknown critical options
   (§5.4.1), repeated non-repeatable options (§5.4.5), option values outside the
   defined length range (§5.4.3, §5.10, RFC 7641 §2, RFC 7959 §2.1, RFC 8613 §2),
   Block SZX 7 (RFC 7959 §2.2), Empty messages carrying a token, options or payload
   (§4.1), Reset that is not Empty and ACK carrying a request (§4.2), NON that is
   Empty (§4.3), reserved code classes and option numbers (§12.1, §12.2).
3. Policy findings under an explicit caller policy: missing OSCORE option where
   object security is required (RFC 8613), use of Proxy-Uri/Proxy-Scheme,
   Uri-Host not matching the expected host, Confirmable request sent to a multicast
   destination (§8.1; multicast is caller metadata), Block sizes or transfer sizes
   above limits (RFC 7959), and the number of active Observe registrations
   (RFC 7641) above a limit.

## Non-goals

- CoAP over TCP/TLS/WebSockets (RFC 8323) — out of scope; signalling class 7 is
  treated as reserved for the UDP message format.
- OSCORE processing/decryption, DTLS, any cryptography.
- Sending messages, retransmission, deduplication, proxying, building messages.
- Content-Format payload decoding (CBOR, link-format).

## Evidence of gap

Checked 2026-12-19. Crate sources downloaded from
`https://static.crates.io/crates/<name>/<name>-<version>.crate` and inspected (no
build, no execution). Queries on the crates.io API: `q=coap`, `q=coap+no_std`.
Negative search results are not proof of absence.

| Crate | Version | URL | License | no_std evidence | What is missing |
|---|---|---|---|---|---|
| `coap-lite` | 0.13.3 (2025-05-10) | https://crates.io/crates/coap-lite | MIT OR Apache-2.0 | `cfg_attr(not(feature="std"), no_std)` with `extern crate alloc`; crate docs: "it does require allocation" | Requires heap (`Vec`/`BTreeMap` options); single parse error; no findings |
| `coap-message` | 0.3.7 (2026-06-11) | https://crates.io/crates/coap-message | MIT OR Apache-2.0 | `#![no_std]` | Trait definitions only (interface), no wire parser |
| `coap-message-utils` | 0.3.12 (2026-10-19) | https://crates.io/crates/coap-message-utils | MIT OR Apache-2.0 | `#![no_std]` | Helpers over `coap-message` traits; depends on minicbor, document-features; no policy |
| `coap-numbers` | 0.2.11 (2026-09-11) | https://crates.io/crates/coap-numbers | MIT OR Apache-2.0 | `#![no_std]` | Constants only (useful reference; not needed as a dependency for 20 constants) |
| `minicoap` | 0.3.0 (2026-11-18) | https://crates.io/crates/minicoap | MIT OR Apache-2.0 | `#![no_std]`, depends on `num_enum` (proc macro) | Zero-copy parse/build with a single error; no option-definition table, no repeat/length/critical checks, no findings |
| `coap-zero` | 0.3.0 (2024-02-16) | https://crates.io/crates/coap-zero | OLFL-1.3 (non-standard license) | `cfg_attr(not(test), no_std)`; heapless 0.7, embedded-nal 0.6, embedded-hal 0.2 | Full stack; license needs human review; not an analyzer |

Decision: **CREATE**. `minicoap` is the closest zero-copy view; an optional bridge
was considered and declined because it would add a proc-macro dependency
(`num_enum`) while our own bounded parser is ~150 lines and must anyway expose the
exact format-error variant the findings need. Recorded as an open question.

## Public API (sketch)

```rust,ignore
pub fn parse_message(input: &[u8]) -> Result<Message<'_>, Error>;
pub fn parse_options(region: &[u8]) -> Options<'_>; // Iterator<Item = Result<CoapOption, Error>>
pub enum OptionKind { IfMatch, UriHost, ETag, IfNoneMatch, Observe, UriPort, LocationPath,
    Oscore, UriPath, ContentFormat, MaxAge, UriQuery, Accept, LocationQuery, Block2, Block1,
    Size2, ProxyUri, ProxyScheme, Size1, Unknown(u16) }
pub const fn is_critical(n: u16) -> bool; is_unsafe; is_no_cache_key;
pub struct BlockValue { num, more, szx }
pub fn validate_message<const N: usize>(msg: &Message<'_>, findings: &mut Findings<N>) -> u32;
pub fn assess_message<const N: usize>(msg: &Message<'_>, ctx: &MessageContext,
    policy: &CoapPolicy<'_>, findings: &mut Findings<N>) -> u32;
pub struct CoapMonitor { .. } // observe(bytes, ctx, policy, findings) + counters
```

## Input/output formats

Input: one CoAP UDP datagram payload (the whole slice is the message). Output:
borrowed `Message` view (token, options region, payload), typed options, counters,
caller-sized `Findings<N>`.

## Invariants

- Version must be 1, TKL ≤ 8; option delta/length nibble 15 only as the 0xFF
  payload marker; option numbers accumulate in `u32` and must stay ≤ 65 535.
- A payload marker must be followed by at least one byte.
- Parsing consumes ≥ 1 byte per option, so work is bounded by input length.
- After a successful `parse_message`, iterating `options()` yields no errors.

## Resource limits

- No heap, no recursion. `Message` ≈ 6 machine words + header (estimate).
- Option repeat tracking uses a 32-bit mask (20 known options).
- `Findings<N>`: `N × size_of::<Option<Finding>>()` (estimate ~12–16 bytes each).

## Error model

`Error` (non-exhaustive, `Copy`): `Truncated`, `UnsupportedVersion(u8)`,
`InvalidTokenLength(u8)`, `ReservedOptionDelta`, `ReservedOptionLength`,
`OptionNumberOverflow`, `EmptyPayloadAfterMarker`.

## Dependencies / features

No runtime dependencies, no Cargo features. Dev: `proptest = "1"`. Fuzz:
`libfuzzer-sys = "0.4"`.

## Licensing rationale

Independently written from RFC 7252, RFC 7641, RFC 7959, RFC 8613, RFC 8132
(section numbers cited, wording paraphrased). MIT OR Apache-2.0.

## Threat model

Adversarial datagrams: extended deltas that overflow the option number, lengths
beyond the slice, marker-only payloads, thousands of 1-byte options. All slicing
is checked; findings storage is bounded with a `dropped` counter; counters
saturate. Payload and option values are not printed by `Debug` (lengths only).

## Synthetic examples

```text
40 01 12 34 B4 74 65 6D 70
|  |  msg id |  Uri-Path "temp" (delta 11, length 4)
|  GET (0.01)
Ver 1, CON, TKL 0
```

## Acceptance cases

- Header with version 2 → `UnsupportedVersion(2)`; TKL 9 → `InvalidTokenLength(9)`.
- Delta 13/14 extended forms decode (hand-derived); delta nibble 15 with length
  ≠ 15 → `ReservedOptionDelta`; accumulated number > 65 535 → `OptionNumberOverflow`.
- `...FF` at end → `EmptyPayloadAfterMarker`.
- Option 9 (OSCORE) critical/safe; 28/60 NoCacheKey; 6 elective/unsafe (§5.4.6 rule).
- Unknown critical option 65 001 → violation; two Uri-Host → repeated violation.
- Block2 SZX 7 → violation; ETag with 9 bytes → length violation.
- Empty message with token → violation; RST with GET → violation; ACK with POST →
  violation; NON Empty → violation.
- Policy: require OSCORE without option → finding; Proxy-Uri → finding;
  Uri-Host mismatch → finding; multicast CON request → finding; Block2 SZX 6
  (1024) over limit 512 → finding; observe registrations over limit → finding once.
- No panics on any prefix of valid messages (property test + fuzz).

## Validation status

NOT_RUN.
