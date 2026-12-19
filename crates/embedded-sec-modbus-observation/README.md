# embedded-sec-modbus-observation

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Passive, receive-only analysis of Modbus TCP and Modbus RTU frames that an operator is
authorized to observe. The crate checks framing (MBAP header, RTU CRC-16) and request and
response fields (quantities, byte counts, coil values). It pairs responses with requests in a
bounded table and evaluates traffic against a caller-declared read-only policy. The result is
typed findings: writes, diagnostics, unknown or user-defined function codes, broadcast writes,
exception storms, unmatched or inconsistent responses. It never builds or sends Modbus traffic.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Dependencies | none |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no allocation-dependent API yet |
| `std` | no | reserved; implies `alloc` |

## Example

```rust,ignore
use embedded_sec_modbus_observation::{Direction, FunctionSet, ObservationPolicy, Observer};

let mut policy = ObservationPolicy::read_only();          // FC 1-4 permitted
policy.permitted = FunctionSet::reads().with(0x2B);       // also allow device identification
let mut observer: Observer<16, 32> = Observer::new(policy);

// One ADU per call; the caller says which side sent it and supplies a timestamp.
let findings = observer.observe_tcp(adu_bytes, Direction::Request, now_us);
for f in findings.iter() {
    // f.code(), f.severity(), f.class(), Display
}
let findings = observer.observe_rtu(rtu_frame, Direction::Response, now_us);
```

See `examples/observe_tcp.rs`.

## Findings

| Code | Class | Default severity |
|---|---|---|
| `MODBUS-MALFORMED` | malformed | medium |
| `MODBUS-INVALID-REQUEST` / `-RESPONSE` | malformed | medium / low |
| `MODBUS-RESERVED-ADDRESS` (RTU 248..=255) | malformed | low |
| `MODBUS-FUNCTION-NOT-PERMITTED` | policy | high (write), medium (diagnostic/unknown/user-defined/encapsulated), low (read/identification) |
| `MODBUS-BROADCAST-WRITE` | policy | high |
| `MODBUS-STATE-CHANGING-DIAGNOSTIC` (FC 8 sub 0x01, 0x03, 0x04, 0x0A, 0x14) | policy | high |
| `MODBUS-EXCEPTION`, `-EXCEPTION-STORM` | advisory | info / medium |
| `MODBUS-UNMATCHED-RESPONSE`, `-RESPONSE-FUNCTION-MISMATCH`, `-DUPLICATE-TRANSACTION`, `-PAIRING-TABLE-FULL`, `-REQUESTS-TIMED-OUT` | advisory | low/medium/info |

Severities are advisory defaults and do not assess risk at a particular site.

## Resource use (estimates, not measurements)

- `Observer<UNITS, PENDING>`: about `24 × PENDING + 24 × UNITS + 72` bytes. `Observer<16, 32>` is about 1.2 KiB.
- `Findings`: 8 slots, about 8 × 12 + 16 bytes. Returned by value per frame.
- No heap. Per-frame work is O(PENDING + UNITS + PDU length). CRC is bitwise (8 iterations per byte, no table).

## Limitations and unsupported cases

- Modbus ASCII and Modbus/TCP Security (TLS) are not supported.
- The caller delimits frames (RTU 3.5-character silence, TCP reassembly) and supplies the
  direction. A wrong direction produces misleading findings.
- `observe_tcp` expects exactly one ADU. For segments that carry several, loop over
  `parse_tcp_adu` and call `observe_tcp_adu`.
- RTU pairing assumes one outstanding request per address (serial master/slave). TCP pairing
  uses (transaction id, unit id).
- File record sub-requests (FC 20/21), FIFO contents and MEI types other than 14 are checked
  for byte-count consistency only.
- Reserved function codes (spec Annex A) are reported as `Unknown` and not named separately.
- Exception-storm thresholds and the response timeout are crate defaults, not specification
  values.

## Reused crates vs. new code

| Candidate | Decision |
|---|---|
| `mbus-core` 0.16 | Not used: GPL-3.0 or commercial license (BLOCKED_LICENSE for this MIT/Apache package). |
| `modbus-core` 0.2 (MIT/Apache, no_std) | Not used: edition 2024 / MSRV 1.85 exceeds this repository's 1.81 floor, and it rejects unknown function codes that an observer must keep. Candidate for a future optional bridge. |
| `rmodbus` 0.13, `tokio-modbus` 0.17, `modbus-rtu` 1.3 | Server framework / std client stacks, with no observation layer. |
| `crc` 3.4 (`CRC_16_MODBUS`) | Not used: MSRV 1.83. A 10-line bitwise CRC-16/MODBUS is implemented locally and tested against the catalogue check value 0x4B37. |

All parsing, validation, pairing and policy code in this crate is new. It is written from the
public Modbus Organization specifications (Application Protocol V1.1b3, Serial Line V1.02,
Messaging on TCP/IP Implementation Guide V1.0b), which are cited and paraphrased.

## License

Licensed under either of MIT or Apache-2.0 at your option.
