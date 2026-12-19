# Design

## Problem

Assess supplied MQTT control packets on small devices without heap: decode the
fields that matter for security review, report normative rule violations and
evaluate an explicit policy using caller-supplied metadata. Full specification:
`../../specifications/mqtt-policy.md`.

## Non-goals

Client/broker behaviour, encoding packets, sessions and retransmission, decoding
individual MQTT 5.0 properties, MQTT-SN, WebSocket framing, any active probing or
credential handling beyond "a password was present".

## Evidence of gap (links, date checked)

Checked 2026-12-19 by downloading crate sources from static.crates.io and reading
`Cargo.toml`, `lib.rs` and packet modules (nothing built or run):

- mqttrs 0.4.1 (Apache-2.0) https://crates.io/crates/mqttrs — no_std without
  default features (heapless 0.7); `Connect` derives `Debug` with
  `pub password: Option<&[u8]>`; no MQTT 5; single error; last release 2021.
- minimq 0.13.6 (MIT) https://crates.io/crates/minimq — client; decoder modules
  are private.
- mqtt-format 0.4.0 (MPL-2.0) https://crates.io/crates/mqtt-format — std (nom 7,
  futures); copyleft.
- mqttbytes 0.6.0 (Apache-2.0) https://crates.io/crates/mqttbytes — needs alloc + bytes.
- gmqtt 0.1.1 (MIT/Apache-2.0) https://crates.io/crates/gmqtt — MQTT 5 only;
  `Login` derives Debug over password bytes.
- embedded-mqtt 0.1.0 (MIT) https://crates.io/crates/embedded-mqtt — 2020, partial.

Queries: crates.io API `q=mqtt`, `q=mqtt+no_std`, `q=mqtt+packet`. Negative
results are not proof of absence.

## Public API

- `decode_variable_byte_integer`, `minimal_variable_byte_integer_len`, `MAX_VARIABLE_BYTE_INTEGER`
- `parse_fixed_header` → `FixedHeader`
- `parse_packet(input, version, &ParseOptions)` → `Frame { header, packet }`;
  `Packet::{Connect, Connack, Publish, Subscribe, Unsubscribe, Other}`
- `validate_topic_name`, `validate_topic_filter` → `FilterShape`
- `validate_frame(&Frame, version, &mut Findings<N>) -> u32`
- `assess_frame(&Frame, &ConnectionContext, &MqttPolicy, &mut Findings<N>) -> u32`
- `SessionMonitor::observe(input, now_ms, &MqttPolicy, &ParseOptions, &mut Findings<N>)`

Layering: `wire` (VBI, bounded reader) → `header`/`packet` (decoding) →
`validate` (violations) and `policy` (findings) → `monitor` (state). Errors are
reserved for "cannot locate fields"; anything still decodable is a finding, so one
packet can yield many findings.

## Input/output formats

One complete packet at the start of the slice. `Frame::encoded_len()` lets the
caller walk a stream. Outputs borrow topic strings from the input; payloads, will
messages and client identifiers are reduced to lengths.

## Invariants

- VBI ≤ 4 bytes, ≤ 268,435,455; every field inside the Remaining Length.
- Strings are valid UTF-8 without U+0000.
- After a successful parse, `SubscribeInfo::subscriptions()` and
  `UnsubscribeInfo::filters()` yield no errors (structure pre-checked).
- Passwords are skipped (`Reader::skip_binary`); no API returns them.

## Resource limits (estimates)

No heap; `Findings<N>` caller-sized; `CapturedUsername` 64 bytes + 2; counters
saturate; `SessionMonitor` ~80 bytes.

## Error model

`Error` is `Copy`, `#[non_exhaustive]`, implements `Display` and
`core::error::Error`. `Violation` and `FindingKind` are `#[non_exhaustive]`.
`Findings` drops overflow and counts it (`dropped()`); `validate_frame` /
`assess_frame` return the number produced including dropped ones.

## Dependencies and features

None at runtime; no features. Dev: proptest. Fuzz package: libfuzzer-sys.
No dependency on other packages in this repository.

## Threat model

Inputs are adversarial: length fields larger than the slice, unterminated VBIs,
property lengths that overrun, invalid UTF-8, thousands of filters. All slicing is
checked (`split_first_chunk`, `split_at_checked`, `get`), arithmetic is checked or
saturating, every loop consumes input. Leakage: password never stored; user name
opt-in and redacted in `Debug`; payload lengths only.

## Open questions

- Should MQTT 5.0 properties be decoded (Topic Alias, Authentication Method,
  duplicate-property detection) behind a feature?
- Should the QoS 2 monitor track packet identifiers in a bounded table instead of
  counts?
- Severity defaults are a judgement call; callers may want to override them.
