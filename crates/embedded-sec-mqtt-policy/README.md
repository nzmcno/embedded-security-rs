# embedded-sec-mqtt-policy

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free analysis of MQTT 3.1 / 3.1.1 / 5.0 control packets that
an operator is authorized to inspect (captured by a sensor, replayed from a
sanitized fixture, or produced by the device's own client). It decodes the
fields needed for assessment, reports protocol rule violations and evaluates an
explicit policy together with caller-supplied connection metadata (for example
"plaintext on port 1883"). Receive-only and offline: it never connects, sends or
tests credentials. Password bytes are never stored; the user name is a length
unless the caller explicitly enables a bounded, `Debug`-redacted copy.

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
use embedded_sec_mqtt_policy::{
    ConnectionContext, Findings, MqttPolicy, ParseOptions, ProtocolVersion,
    SessionMonitor, Transport,
};

let prefixes = ["config/"];
let policy = MqttPolicy::new().with_sensitive_topic_prefixes(&prefixes);
let ctx = ConnectionContext::new(Transport::Plaintext, ProtocolVersion::V3_1_1);
let mut monitor = SessionMonitor::new(ctx);
let mut findings: Findings<16> = Findings::new();

// `packet` holds one complete control packet; `now_ms` is caller time.
let frame = monitor.observe(packet, now_ms, &policy, &ParseOptions::new(), &mut findings)?;
let next = &packet[frame.encoded_len()..];
for f in findings.iter() {
    // f.kind: e.g. FindingKind::CredentialsOverPlaintext, f.severity: Severity::High
}
```

Stateless use: `parse_packet` → `validate_frame` (protocol violations) →
`assess_frame` (policy findings). See `examples/session_audit.rs`.

## What is checked

Decoding errors (`Error`): truncation, Remaining Length longer than four bytes,
fields overrunning the body, invalid UTF-8 or U+0000 in strings, unknown protocol
name/level, trailing bytes in CONNECT and MQTT 5 CONNACK.

Protocol violations (`Violation`): reserved packet types, fixed-header flags,
non-minimal Remaining Length (5.0), fixed body sizes, protocol name/level
mismatch, CONNECT reserved flag, will QoS/retain without will flag, will QoS 3,
password without user name (3.1.1), empty client id with clean session 0 (3.1.1),
MQTT 3.1 client id length, invalid will topic, CONNACK reserved bits / undefined
code / Session Present on refusal, PUBLISH QoS 3, DUP with QoS 0, wildcards in
topic names, empty topic (3.x), zero packet identifiers, empty SUBSCRIBE /
UNSUBSCRIBE, topic filter wildcard placement, subscription options reserved
bits, QoS 3, Retain Handling 3, No Local on shared subscriptions.

Policy findings (`FindingKind`): plaintext transport, credentials over plaintext
(High), anonymous connect, keep alive 0 or above a limit, oversized packets,
subscriptions matching all topics (`#`, `+/#`, `$share/g/#`), `$SYS` wildcards,
retained messages or retained wills on caller-designated sensitive prefixes,
refused connections, QoS 2 publish storms per caller-timed window.

## Resource use (estimates, not measurements)

- No heap, no recursion; all loops bounded by input length.
- `Findings<N>`: about `N × 16–24` bytes.
- `Frame` / `ConnectInfo`: about 110–130 bytes (64-byte optional user name copy).
- `SessionMonitor`: about 80 bytes. Stack use of `observe`: a few hundred bytes (estimate).

## Limitations and unsupported cases

- MQTT 5.0 properties are length-checked and skipped, not decoded. Hence an empty
  PUBLISH topic is not reported for 5.0 (it may be valid with a Topic Alias), and
  property-level rules (duplicate properties, Topic Alias range, Authentication
  Method) are not checked.
- SUBACK/UNSUBACK/PUBACK reason codes are not interpreted; only packet identifiers
  and fixed-length rules.
- The QoS 2 outstanding count is an approximation (counts, no identifier tracking).
- Transport security is caller metadata; the crate cannot see TLS.
- MQTT 3.1 password-without-user-name rules are not checked (only 3.1.1).
- U+0001..U+001F / U+007F..U+009F and non-characters in strings ("SHOULD NOT" in the
  standards) are accepted without a finding.
- WebSocket framing must be removed by the caller; MQTT-SN is out of scope.

## Reused crates vs. new code

All decoding, validation and policy code is new (no runtime dependencies). Existing
decoders were reviewed (mqttrs, minimq, mqtt-format, mqttbytes, gmqtt,
embedded-mqtt) and not reused: none offers a secret-safe view (several derive
`Debug` over password bytes), multi-violation reporting, MQTT 3.1–5.0 coverage
without heap, or policy findings. Details: `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
