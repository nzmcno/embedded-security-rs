# Specification: embedded-sec-mqtt-policy

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (later STATIC_REVIEWED, see `reports/agent-15.md`) |
| Validation | NOT_RUN |
| Owner | agent-15 |

## Problem

Defensive tooling on small devices (ESP32-S3 class, no heap assumed) needs to look
at MQTT control packets it has been *given* (bytes captured by an authorized
sensor, replayed from a sanitized fixture, or produced by the device's own MQTT
client before transmission) together with caller-supplied connection metadata
(for example "this TCP session was plaintext on port 1883") and answer:

1. Is the packet well formed at the framing level (fixed header, Remaining
   Length Variable Byte Integer, length-prefixed fields, UTF-8 strings)?
2. Does it violate a normative rule of MQTT 3.1.1 (OASIS Standard, 2014) or
   MQTT 5.0 (OASIS Standard, 2019) that can be checked from the packet alone
   (reserved flag bits, QoS 3, wildcards in a PUBLISH topic, wildcard placement
   in SUBSCRIBE filters, password flag without user name flag in 3.1.1, empty
   client identifier with clean session 0 in 3.1.1, zero packet identifiers,
   CONNACK reserved bits, ...)?
3. Under an explicit caller-supplied policy, is the observed configuration risky
   (plaintext transport, credentials over plaintext, anonymous connect, keep-alive
   0 or excessive, subscriptions to `#` or `$SYS/#`, retained messages on
   sensitive topic prefixes, bursts of QoS 2 publishes, oversized packets,
   refused connections)?

Credentials are never retained: the decoder records only that a password field
was present and skips its bytes. User names are recorded as a length; a bounded
copy is made only when the caller explicitly opts in, and that copy is redacted
in `Debug`.

## Non-goals

- Acting as an MQTT client or broker, session state, retransmission, encoding packets.
- Decoding individual MQTT 5.0 properties. Property blocks are length-checked and
  skipped (bounded). Consequences (e.g. Topic Alias making an empty topic legal)
  are documented in the limitations.
- Detecting brokers, scanning, sending, credential testing or any active probing.
- MQTT-SN, MQTT over WebSocket framing (the caller strips the WebSocket layer).
- Deep SUBACK/UNSUBACK/PUBACK reason code analysis (only packet identifiers and
  fixed-length rules are checked).

## Evidence of gap

Checked 2026-12-19. Crate sources were downloaded from
`https://static.crates.io/crates/<name>/<name>-<version>.crate` and `Cargo.toml` /
`src/lib.rs` / relevant modules inspected (no build, no execution). Queries on the
crates.io API: `q=mqtt`, `q=mqtt+no_std`, `q=mqtt+packet`. Negative search results
are not proof that no suitable crate exists.

| Crate | Version | URL | License | no_std evidence | What is missing |
|---|---|---|---|---|---|
| `mqttrs` | 0.4.1 (2021-05-26) | https://crates.io/crates/mqttrs | Apache-2.0 | `cfg_attr(not(test), no_std)`; default feature `std` pulls `bytes`; depends on `heapless 0.7` | `Connect` derives `Debug` with `pub password: Option<&[u8]>` (secret exposed in Debug); single error; no MQTT 5; no findings/policy; unmaintained since 2021 |
| `minimq` | 0.13.6 (2026-11-20) | https://crates.io/crates/minimq | MIT | `cfg_attr(not(test), no_std)` | A client; decoder modules (`de`, `packets`) are private (`mod de;` in lib.rs); depends on embassy-time, embedded-io-async, heapless, serde, thiserror |
| `mqtt-format` | 0.4.0 (2023-01-23) | https://crates.io/crates/mqtt-format | MPL-2.0 | no `no_std` attribute; depends on `nom 7`, `futures`, `nom-supreme` | std; copyleft (MPL-2.0) would need review; no policy |
| `mqttbytes` (rumqtt) | 0.6.0 (2021-10-30) | https://crates.io/crates/mqttbytes | Apache-2.0 | unconditional `extern crate alloc`; depends on `bytes` | Requires heap; codec only |
| `gmqtt` | 0.1.1 (2021-11-08) | https://crates.io/crates/gmqtt | MIT/Apache-2.0 | `cfg_attr(not(test), no_std)`, heapless 0.7, num_enum | MQTT 5 only; `Login` derives Debug with `pub password: &[u8]`; no findings |
| `embedded-mqtt` | 0.1.0 (2020-03-27) | https://crates.io/crates/embedded-mqtt | MIT | `#![no_std]` | Old, partial, depends on `bitfield`; no findings |
| `rumqttc` | (not downloaded) | https://crates.io/crates/rumqttc | Apache-2.0 | tokio client | std/async client |

Decision: **CREATE** a bounded, zero-dependency decoder for exactly the fields the
analysis needs, plus validation and policy layers. No candidate offers
secret-safe views (password never stored, redacted Debug), MQTT 3.1/3.1.1/5.0
together without heap, multi-violation reporting, or policy findings. An optional
bridge was not added because no candidate exposes a secret-safe public view.

## Public API (sketch)

```rust,ignore
pub fn decode_variable_byte_integer(input: &[u8]) -> Result<(u32, u8), Error>;
pub fn parse_fixed_header(input: &[u8]) -> Result<FixedHeader, Error>;
pub fn parse_packet<'a>(input: &'a [u8], version: ProtocolVersion, options: &ParseOptions)
    -> Result<Frame<'a>, Error>;
pub fn validate_topic_name(topic: &str) -> Result<(), TopicError>;
pub fn validate_topic_filter(filter: &str) -> Result<FilterShape, TopicError>;
pub fn validate_frame<const N: usize>(frame: &Frame<'_>, version: ProtocolVersion,
    findings: &mut Findings<N>) -> u32;
pub fn assess_frame<const N: usize>(frame: &Frame<'_>, ctx: &ConnectionContext,
    policy: &MqttPolicy<'_>, findings: &mut Findings<N>) -> u32;
pub struct SessionMonitor { .. }   // observe(bytes, now_ms, policy, options, findings)
```

`Packet` variants: `Connect(ConnectInfo)`, `Connack(ConnackInfo)`,
`Publish(PublishInfo)`, `Subscribe(SubscribeInfo)`, `Unsubscribe(UnsubscribeInfo)`,
`Other(OtherInfo)`.

## Input/output formats

Input: one complete MQTT control packet at the start of a byte slice (trailing
bytes after the packet are ignored; `Frame::encoded_len()` tells the caller how far
to advance). Output: borrowed views (topic names and filters borrow the input),
fixed-size counters and a caller-sized `Findings<N>` array.

## Invariants

- Remaining Length uses at most 4 bytes; values are ≤ 268,435,455 (MQTT 3.1.1
  §2.2.3, MQTT 5.0 §1.5.5).
- Every length-prefixed field must fit inside the Remaining Length body.
- UTF-8 encoded strings must be valid UTF-8 and must not contain U+0000
  (MQTT 3.1.1 §1.5.3, MQTT 5.0 §1.5.4); otherwise decoding fails.
- Password bytes are never copied, borrowed into a returned value or printed.
- Username copy only when `ParseOptions::capture_username(true)`; capped at
  `USERNAME_CAPTURE_CAPACITY` (64) bytes, truncated at a UTF-8 boundary;
  `Debug` shows only length and truncation state.

## Resource limits

- No heap. No recursion. Every loop is bounded by input length.
- `Findings<N>`: `N × size_of::<Option<Finding>>()` (estimate ~16–24 bytes each).
- `ConnectInfo` ≈ 110 bytes (dominated by the optional 64-byte username copy).
- `SessionMonitor` ≈ 80 bytes. Estimates, not measurements.

## Error model

`Error` (non-exhaustive, `Copy`): `Truncated`, `MalformedVariableByteInteger`,
`FieldOverrun`, `TrailingBytes`, `InvalidUtf8`, `NullCharacter`,
`UnknownProtocolName`, `UnsupportedProtocolLevel(u8)`. Protocol rule violations
that do not prevent decoding are *findings* (`FindingKind::ProtocolViolation`).

## Dependencies / features

No runtime dependencies. No Cargo features. Dev-dependency: `proptest = "1"`.
Fuzz: `libfuzzer-sys = "0.4"` in the separate `fuzz/` package.

## Licensing rationale

Independently written from the OASIS MQTT 3.1.1 and 5.0 standards (section numbers
cited, wording paraphrased). No code copied from any crate. MIT OR Apache-2.0.

## Threat model

Adversarial packet bytes: lengths larger than the slice, 5-byte VBIs, nested
property lengths that overrun, invalid UTF-8, huge filter lists. Mitigations:
checked slicing (`get`, `split_first_chunk`), no indexing on input-derived offsets,
saturating counters, bounded findings storage with a `dropped` counter.
Information leakage: passwords are never stored; usernames are opt-in and
redacted in `Debug`; will message and publish payload are reduced to lengths.

## Synthetic examples

```text
10 0E 00 04 4D 51 54 54 04 02 00 3C 00 02 63 31
^  ^  protocol name "MQTT"   lvl flg keep  client id "c1"
|  remaining length 14
CONNECT
```

## Acceptance cases

- VBI table values from MQTT 3.1.1 §2.2.3 (0, 127, 128, 16 383, 16 384, 2 097 151,
  2 097 152, 268 435 455) decode; a fifth continuation byte is rejected.
- CONNECT 3.1.1 anonymous → `AnonymousConnect`; plaintext with credentials →
  `CredentialsOverPlaintext`; password without username → violation (3.1.1) but not (5.0).
- Reserved CONNECT flag bit, will QoS 3, will retain without will flag → violations.
- PUBLISH with `+` in topic → violation; QoS 3 → violation; DUP with QoS 0 → violation.
- SUBSCRIBE `#`, `+/#` → `SubscribeAllTopics`; `$SYS/#` → `SysTopicWildcardSubscription`;
  `a/#/b`, `a+/b` → filter violations; SUBSCRIBE flags not `0010` → violation.
- Retained PUBLISH under a caller sensitive prefix → `RetainedOnSensitiveTopic`.
- QoS 2 publishes above the caller threshold inside the window → one `Qos2Storm`.
- Password bytes never appear in `Debug` output of any returned value.
- Truncated input at every prefix length never panics (property test + fuzz).

## Validation status

NOT_RUN.
