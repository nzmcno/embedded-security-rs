# Design

## Scope

Supplied-packet analysis only. The crate never opens sockets, never sends NTP
requests and never builds mode 6/7 queries. It does not set any clock.

## Decisions

- **Zero runtime dependencies.** `sntpc` (no_std client) and `ntp-proto`
  (ntpd-rs) were evaluated (`specifications/ntp-observation.md`); the former
  is a client, the latter is not `no_std`. Neither offers anomaly findings
  for observed packets, so a small decoder is written here.
- **Mode-first dispatch.** The low three bits of octet 0 select the layout:
  48-octet header for modes 0–5, 12-octet control header for mode 6, 8-octet
  private header for mode 7. The only parse error is `Truncated`; every other
  oddity becomes a finding so that hostile or broken packets are still
  reported.
- **Trailer by length (RFC 7822 §7).** Extension fields are walked only while
  more than 24 octets remain; a final 0, 4 (all zero, crypto-NAK), 20 or 24
  octets is classified; anything else is `Malformed`. At most 16 fields.
  MACs are never verified (no keys, no crypto here).
- **Fixed point, no floats.** `Timestamp` (u64 32.32), `ShortFormat` (u32
  16.16), `SignedFixed` (i64 32.32). Differences use `wrapping_sub` and are
  reinterpreted as `i64` (RFC 5905 §6), so exchanges across an era boundary
  work without knowing the era. Offset and delay sums are done in `i128`;
  offset always fits, delay saturates with a flag.
- **Era handling explicit.** `to_unix_seconds(era)` for callers that know the
  era; `to_unix_seconds_near(reference)` picks the era closest to a caller
  reference (build date, RTC), correct within ±68 years.
- **Origin check before measurement.** With an `Exchange`, a response whose
  origin ≠ T1 is reported and no measurement is produced (RFC 5905 §8 bogus
  test); this is also the only (weak) protection against spoofed KoD.
- **Server-like checks** (stratum, LI=3, root distance) apply to modes 1, 2,
  4 and 5 only; client packets legitimately carry stratum 0 and LI=3.
- **Callback sink** `FnMut(Finding)`: no allocation, no fixed finding buffer.
- **Redaction.** `TimePacket` and `ExtensionField` `Debug` print lengths, not
  trailer contents (NTS cookies are client secrets).

## Arithmetic bounds

- `ShortFormat::to_micros`: ≤ (2^32−1)·10^6 / 2^16 < 2^37, fits u64.
- Root distance: two such values summed, fits u64.
- `SignedFixed::to_nanos`: |i64|·10^9 < 2^94, fits i128.
- `to_unix_seconds`: |era|·2^32 + 2^32 < 2^64, fits i128; converted with
  `try_from`.
- `to_unix_seconds_near`: reference ± 2^33 fits i128; result saturated.

## Known limitations

- Leap smearing, interleaved mode and broadcast delay calibration
  are not modelled.
- Kiss-code detection requires stratum 0 and printable ASCII; a non-ASCII
  stratum-0 refid becomes `InvalidStratum`.
- Mode 7 field layout and request codes come from public advisories, not a
  standard.
