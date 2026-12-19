# Design

## Problem

Report the security negotiated by a Bluetooth LE pairing from supplied SMP
PDUs, on `no_std` targets, without ever handling key material. See
`../../../specifications/ble-pairing-audit.md`.

## Non-goals

No Bluetooth I/O, no pairing, no PDU transmission or crafting, no key
material (confirm/random values, LTK/EDIV/Rand, IRK, identity address, CSRK,
public keys, DHKey checks), no BR/EDR SMP, no link-layer encryption tracking.

## Evidence of gap (links, date checked)

Checked 2026-12-19; negative results are not proof of absence.

- `trouble-host` 0.8.0 — https://github.com/embassy-rs/trouble/blob/main/host/src/lib.rs — `mod security_manager` is private (feature `security`); only bond/key types and `PairingFailedReason` are public.
- `bluetooth-host` 0.2.0 — https://docs.rs/bluetooth-host/latest/bluetooth_host/smp/fn.method.html — `smp::method(init, resp, sc)` implements Table 2.8 only; std/tokio host stack, MSRV 1.89 per crates.io.
- `bt-hci` 0.11.0 — HCI types only. `nrf-softdevice` 0.1.0 — SoftDevice wrapper. `ble-doctor` 0.3.3 — host CLI. `alice-ble` 1.0.1 — stack, no_std unverified. `burble` 0.2.2 — MPL-2.0. `bleps` — not on crates.io.

## Public API

- `parse_pdu(&[u8]) -> Result<SmpPdu, Error>`.
- Field types: `Command`, `IoCapability`, `OobDataFlag`, `BondingFlags`,
  `AuthReq`, `KeyDistribution`, `PairingFeatures`, `FailureReason`,
  `KeypressType`.
- Model: `PairingMethod`, `AssociationModel`, `PasskeyRoles`,
  `KeyAuthentication`, `SecurityLevel`, `map_io_capabilities`,
  `select_association_model`, `is_valid_key_size`, `MIN_KEY_SIZE`,
  `MAX_KEY_SIZE`.
- Session: `Direction`, `Role`, `PairingSession`, `PairingSummary`, `Outcome`,
  `Failure`, `Ctkd`, `Anomaly`, `Anomalies`.
- Policy/assessment: `Policy`, `assess`, `Assessment`, `Findings<N>`,
  `Finding`, `FindingKind` (`code()`), `ReservedField`, `Severity`.

## Input/output formats

Input PDUs are L2CAP LE Security Manager channel payloads (code + data).
Lengths are fixed per code (Part H §3.5/§3.6) and enforced exactly. Bit layouts:
AuthReq (Figure 3.3) and Key Distribution (§3.6.1) as documented in
`src/pdu.rs`.

## Derivation rules (with citations)

| Fact | Rule | Source |
|---|---|---|
| Method | SC iff both AuthReq SC bits set | Part H §3.5.1 SC field |
| Association | OOB (legacy: both flags; SC: either) → else no MITM on both → Just Works → else Table 2.8 | §2.3.5.1, Tables 2.6, 2.7, 2.8 |
| Numeric Comparison | only SC, DisplayYesNo/KeyboardDisplay pairs | Table 2.8, §2.3.5.6.2 |
| Key authentication | JW unauthenticated; PE/NC authenticated; OOB depends on channel (unknown ⇒ unauthenticated) | text after Table 2.8 |
| Key size | min of the two maxima; valid 7..=16 | §2.3.4 |
| Bonding | both Bonding_Flags = 0b01 | Table 3.6 (interpretation: bonding requires both) |
| Keys | Pairing Response fields define distribution; EncKey ignored for SC on LE; LinkKey ignored in legacy; response must not add bits | §3.6.1 |
| CTKD | SC and LinkKey in both response fields; h7 iff both CT2 | §3.6.1 LinkKey, §2.4.2.4 |
| Keypress | both Keypress flags and Passkey Entry | §3.5.1 keypress field |
| Security Request | Peripheral → Central; following Pairing Request must meet Bonding/MITM/SC | §2.4.6, §3.6.7 |
| Level | L4: SC + authenticated + 16 octets; L3: authenticated; L2: unauthenticated | Part C §10.2.1 |

The Security Request "SC" property is interpreted as a requested security
property (Part H §2.3.1 lists LE Secure Connections pairing as one).

## Why key-bearing PDUs are withheld

1. Not needed: every reported fact comes from 0x01/0x02/0x05/0x0B/0x0E and
   the *kinds* of later PDUs.
2. Scope: holding confirm/random values or keys from a capture would enable
   offline key recovery (e.g. legacy TK search), an excluded capability.
3. Defence in depth: values never copied cannot leak through `Debug`,
   `Display`, logs or exports. Enforced structurally (no field, no accessor)
   and by tests (exhaustive destructuring, Debug content, size bound).

## Invariants

- Every PDU fed increments `pdus` exactly once (saturating).
- `Assessment::emitted == recorded + dropped` for one call; deterministic.
- `security_level` is `Some` only for `Outcome::Negotiated`, a derivable
  association model and a valid effective key size; Level 1 is never derived
  (it is a policy floor meaning "no requirement").

## Resource limits (estimates)

See README. No heap, no recursion, O(1) per PDU and per assessment
(bounded number of rules; anomalies ≤ 12).

## Error model

`parse_pdu` errors: `Empty`, `Truncated`, `TrailingData` (code and lengths
only). Session and assessment are infallible.

## Dependencies and features

None at runtime. `alloc`/`std` reserved. Dev: `proptest`. Fuzz: `libfuzzer-sys`
in the separate `fuzz/` package. No dependency on other packages of this
repository.

## Threat model

Inputs may be hostile: exact-length parsing, no indexing on input-derived
offsets (fixed-size `first_chunk`), saturating counters. Output contains
negotiated parameters only (no identifiers, no keys). Findings describe
risk documented by the specification, not attack procedures.

## Open questions

- Whether a one-sided invalid key size (e.g. 17 vs 16) should suppress the
  level: currently the level follows the effective (minimum) size and the
  invalid value is reported separately.
- Whether to model multiple simultaneous connections (callers use one session
  per connection today).
- Core v6.0 deltas in Part H were not diffed against v5.4.
