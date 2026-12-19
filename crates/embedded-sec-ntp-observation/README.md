# embedded-sec-ntp-observation

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Decodes NTP datagrams that the caller **supplies** (its own client exchange,
a passive sensor or an offline fixture) and reports anomalies. No network I/O.

- RFC 5905 48-octet header for modes 0–5: leap indicator, version, mode,
  stratum, poll, precision, 16.16 root delay/dispersion, reference id and the
  four 32.32 timestamps.
- Extension fields (RFC 7822) and legacy MAC / crypto-NAK classified **by
  length only**; nothing is verified.
- Kiss-o'-Death codes (`RATE`, `DENY`, `RSTR`, …).
- Mode 6 control and mode 7 private headers decoded so they can be flagged;
  mode 7 `monlist` (request codes 20/42) is reported as an observation.
- With the caller's own T1/T4: RFC 5905 §8 origin check, offset and delay in
  signed 32.32 fixed point using wrapping differences and `i128` sums, and an
  offset threshold. Era handling is explicit (`to_unix_seconds(era)`,
  `to_unix_seconds_near(reference)`).

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API yet |
| `std` | no | Reserved; implies `alloc` |

## Example

```rust,ignore
use embedded_sec_ntp_observation::{assess, Exchange, NtpMessage, NtpPolicy, Timestamp};

let msg = NtpMessage::parse(datagram)?;
let exchange = Exchange::new(Timestamp(t1_sent), Timestamp(t4_received));
let report = assess(&msg, Some(&exchange), &NtpPolicy::new(), |finding| {
    // finding.kind.code(), finding.severity()
});
if let Some(m) = report.measurement {
    let offset_ms = m.offset.to_millis();
}
```

See `examples/assess.rs` (authored, not executed).

## Findings

| Code | Default severity | Trigger |
|---|---|---|
| `NTP-UNSUPPORTED-VERSION` | Low | version not 3 or 4 |
| `NTP-RESERVED-MODE` | Low | mode 0 |
| `NTP-KISS-OF-DEATH` | Medium for DENY/RSTR/RATE, else Low | stratum 0 + ASCII refid |
| `NTP-INVALID-STRATUM` | Low | stratum 0 without kiss code in modes 1/2/4/5 |
| `NTP-UNSYNCHRONIZED-STRATUM` | Medium | stratum 16 |
| `NTP-RESERVED-STRATUM` | Low | stratum 17–255 |
| `NTP-LEAP-UNSYNCHRONIZED` | Medium | LI = 3 in a non-KoD mode 1/2/4/5 packet |
| `NTP-ZERO-TRANSMIT` / `NTP-ZERO-RECEIVE` | Low | zero T3 in any non-KoD packet (RFC 5905 §8 treats it as invalid) / zero T2 in a server response |
| `NTP-ORIGIN-MISMATCH` | High | origin ≠ caller's T1 |
| `NTP-UNEXPECTED-MODE` | Low | exchange supplied but packet is not mode 4 |
| `NTP-NEGATIVE-DELAY` | Low | computed delay < 0 |
| `NTP-OFFSET-BEYOND-THRESHOLD` | Medium | \|offset\| > policy |
| `NTP-ROOT-DISTANCE-EXCEEDED` | Low | root delay/2 + root dispersion > policy (default 1 s) |
| `NTP-MALFORMED-TRAILER` | Low | trailer not RFC 7822-framed |
| `NTP-CONTROL-MESSAGE` / `NTP-CONTROL-WRITE-REQUEST` | Info / Medium | mode 6; write-like opcode |
| `NTP-PRIVATE-MESSAGE` / `NTP-MONLIST` | Info / Medium (request), High (response) | mode 7; monlist |

## Limits

- Time-stamp differences are correct only within ±2^31 s (RFC 5905 §6).
- MACs are not verified; NTS is not decrypted. A finding-free packet is not
  authenticated.
- Mode 7 layout is ntpd-specific and not standardized.
- See `docs/design.md`, `docs/validation.md` and `SECURITY.md`.

## License

MIT OR Apache-2.0.
