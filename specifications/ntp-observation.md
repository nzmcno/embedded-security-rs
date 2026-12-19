# Specification: embedded-sec-ntp-observation

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (later STATIC_REVIEWED, see `reports/agent-12.md`) |
| Validation | NOT_RUN |
| Owner | agent-12 |

## Problem

Embedded devices depend on NTP/SNTP for certificate validity, log ordering and
schedules. A defensive sensor given NTP datagrams (its own client exchanges or
authorized captures) needs to validate them and report anomalies without any
network I/O: header decoding (RFC 5905 §7.3), Kiss-o'-Death packets (§7.4),
legacy control (mode 6, RFC 9327) and private (mode 7, ntpd-specific) packets —
mode 7 "monlist" is a well-known amplification vector and is flagged as an
observation only — leap indicator 3 in server responses, invalid strata, the
origin-timestamp ("bogus") check of RFC 5905 §8, zero transmit timestamps, and
offset/delay computation with documented era handling and overflow safety,
compared against a caller policy threshold.

## Non-goals

- Sending requests, running a clock discipline, selecting/clustering servers.
- Verifying MACs or NTS extension fields (presence is reported by length only).
- Generating or replaying any mode 6/7 traffic.

## Evidence of gap

Checked 2026-12-19 via the crates.io API (`q=ntp`, `q=ntp+packet`, `q=sntp`),
dependency listings and docs.rs source view (no build, no execution).

| Crate | Version | URL | License | no_std evidence | What is missing |
|---|---|---|---|---|---|
| `sntpc` | 0.11.0 | https://crates.io/crates/sntpc | MIT OR Apache-2.0 | `no_std` attribute present in lib.rs source view | SNTP client (sends requests); no passive anomaly findings, no mode 6/7 |
| `ntp-proto` | 2.0.0-alpha.20261113 | https://crates.io/crates/ntp-proto | Apache-2.0 OR MIT | no `no_std` attribute found in lib.rs source view | ntpd-rs internals; std; crypto backends |
| `ntp_usg-proto` | 5.0.0 | https://crates.io/crates/ntp_usg-proto | Apache-2.0 OR MIT | `no_std` attribute present; optional deps incl. `ring`, `aes-siv` | Protocol types + NTS; no policy findings |
| `packet-dissector-ntp` | 0.6.3 | https://crates.io/crates/packet-dissector-ntp | MIT OR Apache-2.0 | no `no_std` attribute found | Dissector framework plug-in; no exchange checks |
| `ntp` | 0.5.0 | https://crates.io/crates/ntp | (not checked) | std client | Client only |

Evidence URLs: https://crates.io/api/v1/crates?q=ntp, https://crates.io/api/v1/crates?q=sntp,
https://docs.rs/crate/sntpc/0.11.0/source/src/lib.rs,
https://docs.rs/crate/ntp_usg-proto/5.0.0/source/src/lib.rs,
https://crates.io/api/v1/crates/ntp_usg-proto/5.0.0/dependencies.
Negative search results are not proof that no suitable crate exists.

Decision: CREATE. The 48-byte header is trivial to decode; the value is the
anomaly/policy layer. Zero runtime dependencies.

## Public API (sketch)

```rust,ignore
let msg = NtpMessage::parse(bytes)?;            // Time / Control / Private
let exchange = Exchange::new(t1_sent, t4_received);
let report = assess(&msg, Some(&exchange), &NtpPolicy::new(), |finding| {});
report.measurement;                             // Option<Measurement { offset, delay: SignedFixed, .. }>
Timestamp::to_unix_seconds(era) / to_unix_seconds_near(reference_unix)
```

## Input/output formats

- Input: one UDP payload `&[u8]`; optional caller timestamps T1/T4 (NTP 32.32).
- Output: decoded header (`TimePacket`), trailer summary (extension fields,
  MAC/crypto-NAK presence), `Report` with `Option<Measurement>` (offset/delay), findings via closure.

## Invariants

- No panics; `parse` needs ≥ 48 bytes for modes 0–5, ≥ 12 for mode 6, ≥ 8 for mode 7.
- Extension-field walk bounded by `MAX_EXTENSION_FIELDS` (16) and input length.
- Timestamp differences computed modulo 2^64 and interpreted as signed 32.32
  (RFC 5905 §6: valid when true difference < 68 years / 2^31 s); sums in `i128`,
  saturated into `i64` with documented behaviour.
- Era: NTP era 0 starts 1900-01-01; Unix conversion offset 2 208 988 800 s; the
  caller supplies an era or a reference Unix time for disambiguation.

## Resource limits

`NtpMessage` < 128 B; no heap; O(n) in trailer length.

## Error model

`Error`: `Truncated { needed, got }`. Everything else is a finding.

## Dependencies / features

None at runtime. `alloc`, `std` reserved. Dev: `proptest`.

## Licensing rationale

Independently authored from RFC 5905, RFC 7822 (extension fields), RFC 9327
(control messages), RFC 8915 (NTS, only to name extension presence), and the
public description of the mode 7 monlist request in CVE-2013-5211 advisories.
No ntpd/NTPsec code consulted. MIT OR Apache-2.0.

## Threat model

Spoofed/replayed server responses (origin mismatch), KoD abuse (RATE/DENY/RSTR
reported), mode 6/7 reconnaissance or amplification traffic (flagged only),
malformed trailers, extreme timestamps (wrapping arithmetic, saturation), huge
offsets (policy threshold). Reference IDs of stratum ≥ 2 servers are IPv4
addresses or hashes — `Debug` of packets does not redact them because they are
server identifiers, documented as such.

## Synthetic examples

Client T1 = 0xE7B0_0000_0000_0000 (hand-picked era-0 seconds), server
T2 = T1 + 1.0 s, T3 = T2 + 0.5 s, T4 = T1 + 2.0 s → offset 0.25 s, delay 1.5 s
(derivation in tests).

## Acceptance cases

1. 47 bytes → `Truncated`; 48-byte v4 server response parses all fields.
2. Offset/delay known answers from hand derivation; wrap across era boundary.
3. Stratum 0 + "RATE" → `KissOfDeath(Rate)`; stratum 0 + non-ASCII → `InvalidStratum`.
4. Mode 7 request code 42 → `PrivateMessage` + `Monlist`; mode 6 → `ControlMessage` (+ `ControlWriteRequest` for write-like opcodes).
5. LI=3 in a non-KoD server response → `LeapUnsynchronized`.
6. Origin ≠ T1 → `OriginMismatch`; transmit 0 → `ZeroTransmitTimestamp`.
7. |offset| > threshold → `OffsetBeyondThreshold`.
8. Trailer of 20/24 bytes → MAC; 4 zero bytes → crypto-NAK; ext field length 3 → malformed.
9. Random bytes never panic (proptest, fuzz).

## Validation status

NOT_RUN.
