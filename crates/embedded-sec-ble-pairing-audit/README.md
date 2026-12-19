# embedded-sec-ble-pairing-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Analyzes Bluetooth LE Security Manager Protocol (SMP) PDUs that the caller
supplies — from an authorized sniffer capture or HCI log of their own devices —
and reports the negotiated pairing security: LE legacy pairing vs LE Secure
Connections, association model (Just Works, Passkey Entry with who
displays/inputs, Numeric Comparison, Out of Band), effective encryption key
size, bonding, MITM protection, cross-transport key derivation (CTKD), key
kinds distributed, failure reason and the resulting LE security mode 1 level.
A caller policy turns this into typed findings with severities and stable
codes. For defensive review only; the crate performs no Bluetooth I/O.

**No key material.** Pairing Confirm/Random, Encryption/Central/Identity/
Identity Address/Signing Information, Public Key and DHKey Check PDUs are
reduced to command kind + length (`SmpPdu::Withheld`). There is no accessor
for their data: the audit does not need it, holding it would turn the crate
into a key-recovery building block (out of scope), and bytes that are never
copied cannot leak through `Debug`, logs or exports.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_ble_pairing_audit::{assess, Direction, Findings, PairingSession, Policy};

let mut session = PairingSession::new();
// Synthetic: NoInputNoOutput on both sides, Bonding only -> legacy Just Works.
let _ = session.feed_bytes(Direction::InitiatorToResponder, &[0x01, 0x03, 0x00, 0x01, 0x10, 0x07, 0x07]);
let _ = session.feed_bytes(Direction::ResponderToInitiator, &[0x02, 0x03, 0x00, 0x01, 0x10, 0x07, 0x07]);
let mut findings = Findings::<16>::new();
let result = assess(&session.summary(), &Policy::new(), &mut findings);
assert_eq!(result.security_level.map(|l| l.number()), Some(2));
for f in findings.as_slice() {
    // e.g. "[medium] SMP-JUST-WORKS: Just Works association: no MITM protection"
    let _ = f;
}
```

See `examples/assess_exchange.rs`.

## API

- `parse_pdu(&[u8]) -> Result<SmpPdu, Error>` — exact-length decoding; typed
  metadata only for 0x01, 0x02, 0x05, 0x0B, 0x0E; reserved codes →
  `SmpPdu::Reserved`.
- `PairingSession::{feed, feed_bytes, summary}` — directional PDUs
  (`Direction::InitiatorToResponder` / `ResponderToInitiator`) → `PairingSummary`.
- `map_io_capabilities`, `select_association_model` — Core Vol 3 Part H
  §2.3.5.1, Tables 2.6, 2.7, 2.8.
- `SecurityLevel::from_pairing` — Vol 3 Part C §10.2.1.
- `assess(&PairingSummary, &Policy, &mut Findings<N>) -> Assessment`.

## Findings

| Code | Severity | When |
|---|---|---|
| `SMP-NO-PAIRING` | Info | no Pairing Request / Failed seen |
| `SMP-INCOMPLETE` | Info | Pairing Request without Response |
| `SMP-PAIRING-FAILED` | Info; Low for Confirm/DHKey/Numeric Comparison failed, Repeated Attempts, Key Rejected | Pairing Failed in latest attempt (reason + sender) |
| `SMP-LEGACY-PAIRING` | Medium | LE legacy pairing (no passive-eavesdropping protection, Part H §2.3.1) |
| `SMP-JUST-WORKS` | Medium; Info if `allow_just_works` | Just Works (no MITM protection) |
| `SMP-MITM-NOT-ACHIEVABLE` | Medium | MITM requested, IO caps give Just Works, pairing not failed |
| `SMP-ASSOCIATION-UNDETERMINED` | Low | reserved IO capability with MITM |
| `SMP-OOB-LEGACY` | Low | OOB with legacy pairing |
| `SMP-OOB-UNVERIFIED` | Info | OOB and policy does not vouch for the OOB channel |
| `SMP-KEY-SIZE-INVALID` | Medium | a Maximum Encryption Key Size outside 7..=16 |
| `SMP-KEY-SIZE-REDUCED` | Low; Medium below `minimum_key_size` | effective key size 7..=15 |
| `SMP-NO-BONDING` | Info; Medium if `require_bonding` | not both Bonding |
| `SMP-KEYPRESS` | Info | keypress notifications negotiated/observed |
| `SMP-CTKD` | Info | LinkKey negotiated under SC (h7 if both CT2) |
| `SMP-KEYDIST-EXCEEDS-REQUEST` | Low | response sets key bits the request did not |
| `SMP-KEYDIST-UNDECLARED` | Low | key PDU kind sent but not negotiated |
| `SMP-SECREQ-IGNORED` | Info | Security Request not followed by pairing |
| `SMP-SECREQ-NOT-MET` | Low | following Pairing Request lacks requested Bonding/MITM/SC |
| `SMP-RESERVED-VALUE` | Low | reserved code point or bits in any decoded field |
| `SMP-PROTOCOL-ANOMALY` | Low | sequencing anomaly (direction, order, malformed, reserved code) |
| `SMP-LEVEL-BELOW-POLICY` | High | negotiated level < `minimum_level` (default Level 4) |

## Resource use (estimates, not measurements)

- `PairingSession` ≈ 40–48 octets; `PairingSummary` ≈ 56–64 octets.
- `Finding` ≈ 8–12 octets; `Findings<24>` ≈ 200–300 octets.
- No heap, no recursion; every operation is O(1) per PDU.

## Limitations and unsupported cases

- LE transport only; SMP over BR/EDR (ACL-U) is not analyzed.
- Link-layer encryption (LL_ENC_REQ) is not SMP: "Negotiated" means the
  feature exchange completed without Pairing Failed, not that encryption
  started. Security Request "ignored" may mean the Central re-encrypted with
  existing keys.
- Direction must be supplied correctly by the caller; mislabelled PDUs are
  reported as anomalies and ignored.
- One connection per session; a new Pairing Request starts a new attempt and
  only the latest attempt is summarized (counters span the session).
- OOB authentication cannot be determined from SMP; the policy decides.
- Bluetooth Core v6.0 additions beyond the v5.4 Part H sections cited are not
  modelled (assumed unchanged; checked against v5.4 text).

## Reused crates vs. new code

No runtime dependencies. BLE host stacks (`trouble-host`, `bluetooth-host`,
`nrf-softdevice`) implement SMP to perform pairing; their SMP internals are
private or std/tokio-bound and offer no passive two-sided analysis or
findings. See `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
