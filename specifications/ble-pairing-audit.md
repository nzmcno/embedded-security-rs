# Specification: embedded-sec-ble-pairing-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-27 |

## Problem

An assessor reviewing their own (or contractually authorized) Bluetooth LE
devices often holds Security Manager Protocol (SMP) PDUs: from an authorized
sniffer capture, a controller HCI log (L2CAP CID 0x0006 payloads) or a host
stack trace. The questions are always the same: did the devices use LE legacy
pairing or LE Secure Connections, which association model was selected (Just
Works, Passkey Entry, Numeric Comparison, Out of Band), what encryption key
size was negotiated, is the result bonded, is MITM protection achieved, was
cross-transport key derivation (CTKD) negotiated, which key kinds were
distributed, and why did pairing fail? From those facts the achieved LE
Security Mode 1 level follows. No permissive `no_std` library answers these
questions from supplied PDUs with typed, policy-driven findings.

## Non-goals

- No Bluetooth I/O, no sniffer/radio driver, no HCI transport, no pairing
  initiation, no PDU injection or crafting for transmission.
- **No key material handling.** Pairing Confirm (0x03), Pairing Random (0x04),
  Encryption Information (0x06), Central Identification (0x07), Identity
  Information (0x08), Identity Address Information (0x09), Signing Information
  (0x0A), Pairing Public Key (0x0C) and Pairing DHKey Check (0x0D) are reduced
  to *command kind + length*. The crate never extracts, stores, compares or
  prints confirm/random values, LTK/EDIV/Rand, IRK, identity addresses, CSRK,
  public keys or DHKey check values. Rationale: (1) the audit questions above
  are answered entirely by the Pairing Feature Exchange, Pairing Failed,
  Security Request and Keypress Notification PDUs; (2) retaining those values
  would make the crate a building block for key recovery (for example
  brute-forcing a legacy-pairing TK), which is an excluded capability
  (`standards/security.md`); (3) defensively, a value that is never copied
  cannot leak through `Debug`, `Display`, logs or exports.
- No BR/EDR (ACL-U) SMP analysis; LE transport only.
- No link-layer encryption observation (LL_ENC_REQ etc.): whether encryption
  was actually started is outside SMP and is not inferred.

## Evidence of gap

Checked 2026-12-19 (crates.io API queries `smp`, `security manager`,
`ble pairing`, `bluetooth smp`, `trouble-host`, `bt-hci`, `bleps`,
`nrf-softdevice`). Negative search results are not proof of absence.

| Crate | Version | URL | License | no_std | What it does | Missing |
|---|---|---|---|---|---|---|
| `trouble-host` | 0.8.0 | https://docs.rs/trouble-host/0.8.0/trouble_host/all.html ; https://github.com/embassy-rs/trouble/blob/main/host/src/lib.rs | Apache-2.0 OR MIT | yes | Async BLE host; SMP implementation behind `security` feature | `mod security_manager` is private; only `BondInformation`, `IdentityResolvingKey`, `LongTermKey`, `OobData`, `PairingFailedReason` re-exported. No public PDU parser, no passive two-sided analysis, no findings |
| `bluetooth-host` | 0.2.0 | https://docs.rs/bluetooth-host/latest/bluetooth_host/smp/fn.method.html | MIT | no (tokio, serde_json, getrandom) | Full host stack; `smp::method(init, resp, sc)` maps Table 2.8 | Std/tokio host, MSRV 1.89 (crates.io metadata); no OOB/MITM rule selection from PDUs, no PDU parser API, no level/finding analysis |
| `bt-hci` | 0.11.0 | https://crates.io/crates/bt-hci | MIT OR Apache-2.0 | yes | HCI command/event types | HCI only, no SMP; MSRV 1.87 |
| `ble-doctor` | 0.3.3 | https://crates.io/crates/ble-doctor | MIT | n/a | Host CLI with BLE security checks | Not a library; host tool, active probing |
| `nrf-softdevice` | 0.1.0 | https://crates.io/crates/nrf-softdevice | MIT OR Apache-2.0 | yes | Nordic SoftDevice bindings | Vendor binary stack wrapper; no passive PDU analysis |
| `alice-ble` | 1.0.1 | https://docs.rs/crate/alice-ble/latest/source/Cargo.toml.orig | MIT OR Apache-2.0 | not verified | BLE stack (pairing listed) | Stack, not an analyzer; no_std not evidenced |
| `burble` | 0.2.2 | https://crates.io/crates/burble | MPL-2.0 | no | User-mode BLE library | Copyleft (would be BLOCKED_LICENSE); host stack |
| `bleps` | — | https://crates.io/api/v1/crates/bleps (no crate returned) | — | — | Git-only ESP BLE stack (not on crates.io) | Not published; stack not analyzer |

Decision: **CREATE** — an analysis/policy layer over supplied PDUs. Stacks
implement SMP to *perform* pairing; none expose a passive, two-sided,
key-material-free analyzer with findings.

Specification sources (cited, paraphrased; not copied):

- Bluetooth Core Specification v5.4, Vol 3 Part H (Security Manager):
  https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-54/out/en/host/security-manager-specification.html
  — §2.3.1 security properties (legacy pairing gives no passive-eavesdropping
  protection), §2.3.2 IO capabilities, §2.3.3 OOB data flag semantics,
  §2.3.4 encryption key size (7..=16, shorter maximum wins),
  §2.3.5.1 method selection + Tables 2.6 (legacy OOB/MITM rules), 2.7 (SC
  OOB/MITM rules), 2.8 (IO capability → association model), §2.3.5.2/2.3.5.3
  (Just Works / Passkey eavesdropping notes), §2.3.5.6.2 (Numeric Comparison),
  §2.4.2.4 (CTKD, CT2/h7), §2.4.6 (Peripheral Security Request), §3.3 Table
  3.3 (command codes; reserved codes ignored), §3.5.1/3.5.2 (Pairing
  Request/Response fields, Tables 3.4–3.6, Figure 3.3 AuthReq), §3.5.5 Table
  3.7 (Pairing Failed reasons), §3.5.8 Table 3.8 (keypress types), §3.6.1
  (key distribution bits and rules), §3.6.7 (Security Request).
- Same spec, Vol 3 Part C (GAP) §10.2.1 LE security mode 1 levels 1–4:
  https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-54/out/en/host/generic-access-profile.html
- Core v6.0 is current; the cited Part H structures are unchanged in the
  sections used (assumption — checked against v5.4 text only).

## Public API (sketch)

```rust,ignore
pub fn parse_pdu(pdu: &[u8]) -> Result<SmpPdu, Error>;
pub enum SmpPdu {                         // #[non_exhaustive]
    PairingRequest(PairingFeatures), PairingResponse(PairingFeatures),
    PairingFailed(FailureReason), SecurityRequest(AuthReq),
    KeypressNotification(KeypressType),
    Withheld { command: Command, len: usize },   // 0x03,0x04,0x06-0x0A,0x0C,0x0D
    Reserved { code: u8, len: usize },           // codes Table 3.3 marks reserved
}
pub struct PairingFeatures { io_capability, oob, auth_req: AuthReq, max_key_size: u8,
                             initiator_keys: KeyDistribution, responder_keys: KeyDistribution }
pub fn map_io_capabilities(PairingMethod, initiator: IoCapability, responder: IoCapability) -> Option<AssociationModel>;
pub fn select_association_model(PairingMethod, &PairingFeatures, &PairingFeatures) -> Option<AssociationModel>;
pub struct PairingSession;                // feed(Direction, &SmpPdu), feed_bytes(Direction, &[u8]), summary()
pub struct PairingSummary;                // outcome, method, association, key auth, key size, bonding, CTKD, keys, failure...
pub struct Policy;                        // minimum_level, minimum_key_size, allow_just_works, require_bonding, assume_oob_authenticated
pub fn assess<const N: usize>(&PairingSummary, &Policy, &mut Findings<N>) -> Assessment;
```

## Input/output formats

- Input PDU = SMP command as carried in the L2CAP B-frame payload on the LE
  Security Manager channel (code octet + data). Expected total lengths:
  0x01/0x02 → 7; 0x03/0x04/0x06/0x08/0x0A/0x0D → 17; 0x05/0x0B/0x0E → 2;
  0x07 → 11; 0x09 → 8; 0x0C → 65. Shorter → `Error::Truncated`, longer →
  `Error::TrailingData` (§3.5.5 reason 0x0A treats invalid length as invalid
  parameters). Reserved codes are returned as `SmpPdu::Reserved` (§3.3: ignore).
- AuthReq bits (Figure 3.3): b1b0 Bonding_Flags (00 none, 01 bonding, 10/11
  reserved), b2 MITM, b3 SC, b4 Keypress, b5 CT2, b6–b7 reserved.
- Key Distribution bits (§3.6.1, Figure 3.11): b0 EncKey, b1 IdKey, b2 SignKey,
  b3 LinkKey, b4–b7 reserved.
- Reserved code points (IO capability ≥ 0x05, OOB flag ≥ 0x02, failure reason
  0x00/≥ 0x10, keypress type ≥ 5) map to `Reserved(u8)` variants, never errors.

## Invariants

- No panic, no allocation, no recursion; parse is O(1); session feed O(1);
  assess O(1) (bounded number of finding rules).
- `SmpPdu` contains no field derived from bytes of key-bearing PDUs other than
  their total length (enforced structurally; tested by exhaustive
  destructuring and a size bound).
- Session derivation is deterministic; a new Pairing Request starts a new
  attempt (§3.5.5: subsequent pairing restarts at feature exchange).
- Association model and method follow §2.3.5.1/Tables 2.6–2.8 exactly; OOB
  is classed *authenticated* only when the caller asserts the OOB channel is
  eavesdropping-resistant (`Policy::assume_oob_authenticated`), otherwise
  unauthenticated (§2.3.5.1 text after Table 2.8).
- Security level: Level 4 = SC + authenticated + 16-octet key; Level 3 =
  authenticated; Level 2 = unauthenticated; computed only for a negotiated,
  non-failed exchange with a valid key size (Vol 3 Part C §10.2.1).

## Resource limits

`PairingSession` ≈ 40–48 octets; `Finding` ≈ 8–12 octets; `Findings<24>` ≈
300 octets (estimates, not measured). No heap.

## Error model

`parse_pdu` → `Error::{Empty, Truncated{code,expected,actual},
TrailingData{code,expected,actual}}` (`Copy`, `Display`,
`core::error::Error`). Session/assessment are infallible; protocol oddities
become `Anomaly` findings; buffer exhaustion is counted in `dropped`.

## Dependencies / features

None. `alloc`/`std` reserved (no API change). Dev: `proptest`. Fuzz:
`libfuzzer-sys` (separate package).

## Licensing rationale

Independent implementation from the public Bluetooth Core Specification,
sections cited above; tables paraphrased as code. No code from GPL dissectors
(Wireshark `packet-btsmp.c` was not consulted). MIT OR Apache-2.0.

## Threat model

PDUs may come from a hostile or broken device: all parsing is bounds-checked
and length-exact. The analyzer cannot be used to recover keys because it
never sees them. Captures contain identifiers: the crate retains none (Identity
Address Information is withheld). Findings describe negotiated security and
spec-documented risk only; no attack steps.

## Synthetic examples

Pairing Request `01 03 00 01 10 07 07` (NoInputNoOutput, no OOB, bonding, max
16, keys Enc|Id|Sign) + Pairing Response `02 03 00 01 10 07 07` → legacy, Just
Works, unauthenticated, 16-octet key, bonded → Level 2; findings
SMP-LEGACY-PAIRING, SMP-JUST-WORKS, SMP-LEVEL-BELOW-POLICY (default policy
requires Level 4).

## Acceptance cases

Every IO capability pair (25) in both legacy and SC tables; OOB/MITM rule
tables 2.6/2.7 (16 combinations each); key sizes 6, 7, 15, 16, 17 (+0, 255);
reserved bits/values in every field; truncation at every length for every
code; trailing data; unknown codes; empty input; key-bearing PDUs expose only
kind+len; failures per reason; security request ignored / not met; CTKD with
and without CT2; key distribution exceeding request and undeclared key PDUs;
direction anomalies; findings capacity 0/1; proptest no-panic; fuzz target.

## Validation status

NOT_RUN.
