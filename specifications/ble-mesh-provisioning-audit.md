# Specification: embedded-sec-ble-mesh-provisioning-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-54 |

## Problem

A Bluetooth Mesh device joins a network through *provisioning*, a protocol of its own. It is not the pairing that
`ble-pairing-audit` covers. How well the exchange was protected against an active attacker depends on three choices in
one PDU: the algorithm, the way the device's public key travelled, and the authentication method. The owner of the
devices often has the PDUs, for example in the log of their own provisioner, but no permissively licensed `no_std`
library was found that turns them into an answer.

The package describes the unprovisioned device beacon and the provisioning PDUs, checks their order, and reports
findings. If the recording does not show enough, the answer is an explicit "unknown" with a reason.

## Non-goals

- No radio, no bearer, no sending, no building of PDUs.
- No calculation of keys, confirmations or AuthValues, and no function that takes a candidate OOB value.
- No access to Public Key, Confirmation, Random, Data or record contents. They are reduced to kind and length. The
  session keeps some of them for a short time in private buffers, only to compare them for equality.
- No reassembly: PB-ADV segments (FCS, transactions), PB-GATT proxy framing and Remote Provisioning messages must be
  unpacked by the caller. Retransmissions must be removed.
- No check that a public key is a valid curve point, and no check of a Device Certificate.
- No analysis of the network after provisioning.

## Evidence of gap

Checked 2026-12-23 on crates.io with the queries `bluetooth mesh`, `ble mesh`, `mesh provisioning`, `btmesh`,
`bluetooth-mesh` and `provisioning pdu`. A search without result does not prove absence.

| Crate | Version | URL | License | no_std | What it does | What is missing |
|---|---|---|---|---|---|---|
| `bluetooth-mesh-stack` | 0.2.0 | https://crates.io/crates/bluetooth-mesh-stack | MIT | no (tokio, serde_json, `Vec`; MSRV 1.89) | Mesh stack | `Capabilities::parse` is private and drops bit 1 of OOB Type; old algorithm only; no record PDUs; no findings |
| `bluetooth_mesh` | 0.1.4 | https://crates.io/crates/bluetooth_mesh | GPL-3.0-only | no (`#![no_std]` is commented out) | Mesh stack | BLOCKED_LICENSE; code not read beyond licence, file list and crate root line |
| `ble-mesh` | 0.1.1 | https://crates.io/crates/ble-mesh | Apache-2.0 | n/a | Empty placeholder | everything |
| `amaran-mesh` | 1.15.0 | https://crates.io/crates/amaran-mesh | MIT | no `no_std` attribute found (MSRV 1.89, edition 2024) | Controls one maker's lights; public `ProvisioningCapabilities::parse` | provisioner side only; brings p256, aes and serde; no findings |
| `bluer` | 0.17.4 | https://crates.io/crates/bluer | BSD-2-Clause (crates.io metadata) | no | Host interface to BlueZ | not opened; a host interface, not a parser of supplied PDUs |

Decision: **CREATE**, without runtime dependencies.

## Sources

- Mesh Protocol v1.1 (2023-09-12), Bluetooth SIG, PDF from https://www.bluetooth.com/specifications/specs/mesh-protocol/:
  sections 1.3.2, 3.10.2, 3.11.3, 5.4.1 to 5.4.4, 7.1.2.2.1, 8.7 and 8.13. Facts are given in own words.
- Mesh Security Overview v1.0 (2025-04-28), Bluetooth SIG:
  https://www.bluetooth.com/wp-content/uploads/2025/04/MeshSecurityOverview_INFO_v1.0-1.pdf, Tables 3.1, 3.2 and 8.1,
  sections 3.5, 7.5 and 9.4.
- CERT/CC VU#799380 (https://kb.cert.org/vuls/id/799380), the CVE records of CVE-2020-26556, -26557, -26559 and -26560,
  and the notices linked from
  https://www.bluetooth.com/learn-about-bluetooth/key-attributes/bluetooth-security/reporting-security/.
- Zephyr v4.5.1, `subsys/bluetooth/mesh/{prov.c,prov.h,provisioner.c,provisionee.c,beacon.c}` (Apache-2.0).
- ESP-IDF v5.5.7, `components/bt/esp_ble_mesh/core/{prov_common.c,prov_common.h,prov_node.c,prov_pvnr.c}` (Apache-2.0).

## Public API (sketch)

```rust,ignore
pub fn parse_pdu(bytes: &[u8]) -> Result<Pdu, Error>;
impl UnprovisionedBeacon { pub fn parse(&[u8]) -> Result<Self, Error>; pub fn from_service_data(&[u8]) -> Result<Self, Error>; }

impl ProvisioningSession {
    pub const fn new() -> Self;
    pub fn feed_beacon(&mut self, bytes: &[u8]) -> Result<UnprovisionedBeacon, Error>;
    pub fn feed_bytes(&mut self, direction: Direction, bytes: &[u8]) -> Result<Pdu, Error>;
    pub fn link_closed(&mut self);
    pub fn summary(&self) -> Summary;
}
impl Summary { pub fn protection(&self) -> Protection; }
impl OutputAction { pub const fn estimate(self, size: u8) -> Option<EntropyEstimate>; } // InputAction alike
pub fn assess<const N: usize>(&Summary, &Policy, &mut Findings<N>) -> Assessment;
```

## Input/output formats

Beacon (section 3.10.2): type octet 0x00, Device UUID (16), OOB Information (2, big-endian), optional URI Hash (4);
19 or 23 octets. PB-GATT service data (Table 7.3) has only UUID and OOB Information, 18 octets.

Provisioning PDU (section 5.4.1): the first octet holds two zero bits and the 6-bit type. Lengths include that octet.
The specification refers to the Assigned Numbers for the type values. That document was not opened; the values below agree
with ESP-IDF (`prov_common.h:44-57`) and with the sample data in sections 8.7 and 8.13.

| Type | Name | Sender | Length |
|---|---|---|---|
| 0x00 | Invite | provisioner | 2 |
| 0x01 | Capabilities | device | 12 |
| 0x02 | Start | provisioner | 6 |
| 0x03 | Public Key | both | 65 |
| 0x04 | Input Complete | device | 1 |
| 0x05 | Confirmation | both | 17 or 33 |
| 0x06 | Random | both | 17 or 33 |
| 0x07 | Data | provisioner | 34 |
| 0x08 | Complete | device | 1 |
| 0x09 | Failed | device (see below) | 2 |
| 0x0A | Record Request | provisioner | 7 |
| 0x0B | Record Response | device | 8 or more |
| 0x0C | Records Get | provisioner | 1 |
| 0x0D | Records List | device | 3 or more, odd |

17 octets belong to the CMAC algorithm, 33 to the HMAC algorithm. Failed is normally sent by the device; the text on the
provisioning timer in section 5.4.4 also lets the provisioner send it, so both directions are accepted.

Order: optional record PDUs, Invite, Capabilities, Start, Public Key (provisioner), Public Key (device, only if the key
is sent in band), Input Complete (only with Input OOB), Confirmation (provisioner, device), Random (provisioner, device),
Data, Complete.

## Protection verdict

Follows Tables 3.1 and 3.2 of the Mesh Security Overview. The first matching row counts.

| Condition | Verdict |
|---|---|
| public keys, confirmations or randoms of both sides are identical | not protected (identical values) |
| Start missing | unknown |
| Start has a reserved algorithm or key type, a prohibited method, or size 0 with input/output | unknown |
| key in band, no OOB | not protected |
| key in band, old algorithm, any method | not protected |
| sequence anomaly in this attempt | unknown |
| a step is missing | unknown |
| no Complete PDU | unknown |
| OOB public key | depends on where the key came from |
| key in band, new algorithm, OOB method | depends on the OOB value, with an estimate if there is one |

There is no verdict "secure". A bad choice in Start is reported even if the rest is missing, because nothing later can
repair it.

## Entropy estimate

Upper bound: log2 of the number of possible values, if every value is equally likely (section 5.4.2.4).

- numeric, `n` digits: 10^n values; blink, beep, vibrate, push, twist: 1 to 10^n - 1, so 10^n - 1 values
- alphanumeric, `n` characters from 36: 36^n values

| n | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|---|
| numeric and counts, whole bits | 3 | 6 | 9 | 13 | 16 | 19 | 23 | 26 |
| alphanumeric, whole bits | 5 | 10 | 15 | 20 | 25 | 31 | 36 | 41 |

The Security Overview (section 3.5) gives about 25 bits for 5 and about 41 bits for 8 alphanumeric characters, which
agrees. Sizes above 8 are reserved in v1.1, so they get no estimate. Static OOB gets none either: neither length nor
origin of the value is in the PDUs.

The policy's default minimum of **40 bits is this package's own number**: 2^40 = 1,099,511,627,776 values; a search
within the 120-second minimum timer of section 5.4.4 would need about 9.2 * 10^9 tries per second.

## Invariants

- Every call to `feed_bytes` counts one PDU (saturating) and never panics.
- `emitted == recorded + dropped` for one call of `assess`.
- Exactly one verdict finding per call, emitted first.
- "Depends" verdicts only for a completed attempt without missing steps and without anomalies.
- No public item, `Debug` or `Display` output contains octets of withheld PDUs, provided that every PDU is fed from its
  type octet on. The README names what a wrongly cut PDU can show. `Debug` of the beacon hides UUID and hash.

## Resource limits

No heap, no recursion. Work per PDU is linear in its length. The session holds 4 public keys (64 octets) and 4 values
of up to 32 octets, about 400 octets, plus state: roughly 500 octets (estimate). `Findings<N>` is bounded by `N`;
findings beyond it are counted.

## Error model

`Error` is `Copy` and carries only type and lengths: `Empty`, `PaddingBits`, `Truncated`, `TrailingData`,
`InvalidLength`, `NotUnprovisionedBeacon`, `BeaconLength`. Session and assessment do not fail; what they cannot place
becomes an anomaly.

## Dependencies / features

None at runtime. `alloc` and `std` are reserved. Dev: `proptest`. Fuzz package: `libfuzzer-sys`.

## Licensing rationale

Own code under MIT OR Apache-2.0. The specifications are copyrighted: sections are cited, facts are in own words, no
text or tables are copied. Zephyr and ESP-IDF were read to compare behaviour; no code was taken.

## Threat model

- The PDUs may be hostile: exact lengths, no unchecked indexing, saturating counters.
- The recording may be cut, reordered or mislabelled: explicit anomalies and an unknown verdict.
- The recording holds sensitive values: withheld from every output, buffers are private.
- An attacker in the middle may have changed the Capabilities in the recording. The package cannot see that; the owner
  must compare them with what the product really supports.
- Misuse as an attack tool: no candidate input, no confirmation values, no key derivation.

## Synthetic examples

- `00 05`: Invite, attention 5 s.
- `01 01 00 03 00 00 00 00 00 00 00 00`: one element, both algorithms, no OOB at all.
- `02 00 00 00 00 00`: CMAC, key in band, no OOB. Verdict: not protected.

## Acceptance cases

1. Complete exchange, new algorithm, key in band, 8 alphanumeric characters: depends on the OOB value, 41 bits.
2. The same with one PDU removed, for every PDU: never a "depends" verdict.
3. No OOB, key in band: not protected, also if the recording ends after Start.
4. Old algorithm with static OOB, key in band: not protected; with the new algorithm on offer an extra finding.
5. Identical public keys, confirmations or randoms: one finding each, not protected.
6. Every reserved or prohibited field value gives a finding.
7. Every PDU type at every wrong length gives an error.
8. The octets of withheld PDUs do not appear in any `Debug` output.
9. Arbitrary input never panics (proptest and fuzz target).

## Validation status

NOT_RUN.
