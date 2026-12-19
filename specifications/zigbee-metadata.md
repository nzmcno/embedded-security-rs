# Specification: embedded-sec-zigbee-metadata

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE (self-contained core; optional differential bridge to `ieee802154` behind a feature) |
| Target | PORTABLE_NO_STD (acquisition is EXTERNAL_HARDWARE: ESP32-S3 has no IEEE 802.15.4 radio) |
| Status | SPECIFIED (later STATIC_REVIEWED, see `reports/agent-19.md`) |
| Validation | NOT_RUN |
| Owner | agent-19 |

## Problem

Defensive assessments of Zigbee installations need to answer, for frames that an
authorized sniffer (an external IEEE 802.15.4 transceiver such as an nRF52840,
CC2652 or ESP32-H2/C6 running receive-only firmware) has already captured:

1. Is the IEEE 802.15.4 MAC frame well formed (frame control, addressing modes,
   PAN ID presence, auxiliary security header length, FCS)?
2. What public, cleartext metadata does it carry (frame type, sequence number,
   addressing, security level, key identifier mode, frame counter, Zigbee NWK
   and APS header fields)?
3. Does that metadata indicate a weak or suspicious configuration under an
   explicit caller policy: network traffic without NWK security, APS data
   without APS security where the caller requires it, unknown frame versions,
   reserved addressing modes, frame counters that do not increase for a given
   source (possible replay or state loss), beacons advertising that joining is
   permitted, malformed lengths?

The ESP32-S3 (first target of this repository) cannot receive 802.15.4. This
package is therefore an offline analyzer of supplied bytes, portable to any
`no_std` target, including an ESP32-S3 that receives frames from an external
radio over UART/SPI/USB (the transport adapter is out of scope).

## Non-goals

- Decryption, MIC verification, key handling of any kind, key-transport parsing,
  install-code handling. No key material enters the API.
- Transmitting, injecting, jamming, spoofing, or replaying frames.
- ZCL (cluster library) payload decoding, ZDO decoding, Green Power frames,
  Touchlink / inter-PAN APS decoding (inter-PAN NWK frames are classified only).
- IEEE 802.15.4-2015 multipurpose, fragment and extended frame layouts (classified
  by frame type, header not decoded).
- IEEE 802.15.4-2015 Information Element *contents*: header IEs are
  length-skipped only; payload IEs are not parsed.
- IEEE 802.15.4-2003 MAC security (its security material layout differs from the
  2006+ auxiliary security header; reported as "not decoded").
- 6LoWPAN / Thread payloads (a caller analysing Thread must disable NWK decoding).

## Evidence of gap

Checked 2026-12-19. Crate sources were downloaded from
`https://static.crates.io/crates/<name>/<name>-<version>.crate` and inspected
(no build, no execution). crates.io API queries: `q=ieee802154`, `q=zigbee`.
Negative search results are not proof that no suitable crate exists.

| Crate | Version | URL | License | no_std evidence | What is missing |
|---|---|---|---|---|---|
| `ieee802154` (rust-iot) | 0.6.1 | https://crates.io/crates/ieee802154 , https://github.com/rust-iot/rust-ieee802.15.4 | 0BSD (LICENSE file inspected in the 0.6.1 tarball) | `#![no_std]` in `src/lib.rs` | `Header::try_read` decodes the MHR for frame versions 2003/2006/2015 but rejects reserved addressing modes and frame version 3 with errors (no findings); always reads a sequence number and ignores IEs; `Frame::try_read` refuses secured frames and computes `bytes.len() - *offset - 2` unchecked in `FooterMode::Explicit` (possible overflow on short input); no FCS check; no Zigbee NWK/APS; mandatory deps `ccm 0.4`, `cipher 0.3`, `byte 0.2`, `hash32 0.2`. |
| `dot15d4-frame` | 0.1.2 | https://crates.io/crates/dot15d4-frame | MIT OR Apache-2.0 | `cfg_attr(not(any(test, feature = "std")), no_std)` | 802.15.4 frame reader/writer including IEs and aux security header; no Zigbee layers, no findings. Not used (bridge scope limited to the crate named in the task). |
| `zigbee-mac` / `zigbee-core` (zigbee-rs) | 0.1.0 | https://crates.io/crates/zigbee-core | MIT OR Apache-2.0 | described as `no-std` (not verified in source) | Full protocol stacks (with security/key handling); not an offline metadata/policy analyzer. |
| `panweave-mac`, `panweave-codec` | 0.3.0 / 0.2.0 | https://crates.io/crates/panweave-codec | MIT OR Apache-2.0 | not verified | Zigbee stack codec incl. CCM* and key hierarchy; no defensive findings. |
| `zigbee-primitives` (zigbee-bridge) | 0.5.0 | https://crates.io/crates/zigbee-primitives | MIT | not verified | Host bridge types; not an analyzer. |
| `litz-ieee802154` | 0.17.0 | https://crates.io/crates/litz-ieee802154 | Apache-2.0 | not verified | Simulator data frames and airtime; not an analyzer. |

Gap: no crate found that, without allocation or key handling, parses MAC + Zigbee
NWK + APS cleartext metadata tolerantly and turns it into typed, policy-driven
findings with bounded per-source frame-counter tracking.

## Public API (sketch)

```rust,ignore
pub fn crc16_kermit(data: &[u8]) -> u16;
pub fn parse_mac_frame(frame: &[u8], fcs: FcsMode) -> Result<MacFrame<'_>, Error>;
pub fn parse_beacon(payload: &[u8]) -> Result<BeaconInfo, Error>;
pub fn parse_nwk_frame(bytes: &[u8]) -> Result<NwkFrame<'_>, Error>;
pub fn parse_aps_frame(bytes: &[u8]) -> Result<ApsFrame<'_>, Error>;
pub struct Analyzer<const N: usize> { .. }
impl<const N: usize> Analyzer<N> {
    pub const fn new(policy: Policy) -> Self;
    pub fn analyze(&mut self, frame: &[u8], fcs: FcsMode) -> Report;
}
#[cfg(feature = "ieee802154-bridge")]
pub mod ieee802154_bridge { pub fn cross_check_header(frame: &[u8]) -> CrossCheck; }
```

## Input/output formats

Input: one IEEE 802.15.4 PSDU (MHR + MAC payload [+ FCS when the caller says so]),
without PHY preamble/SFD/PHR. Output: borrowed views (`MacFrame<'a>`, `NwkFrame<'a>`,
`ApsFrame<'a>`) and a `Copy` `Report` with up to `MAX_FINDINGS` findings.

Sources (cited and paraphrased, not copied):
- IEEE Std 802.15.4-2006 §7.2.1 (general MAC frame format: frame control,
  sequence number, addressing fields, auxiliary security header, FCS),
  §7.2.1.1.5 (PAN ID compression), §7.2.2.1.2 (superframe specification),
  §7.2.1.9 FCS (16-bit ITU-T CRC), §7.6.2 (auxiliary security header).
- IEEE Std 802.15.4-2015 §7.2.2 (frame control incl. sequence-number suppression
  and IE present), Table 7-2 (PAN ID field presence), §7.4.1/§7.4.2 (header and
  payload IE descriptor formats; used for length skipping only), §9.4 (auxiliary
  security header incl. frame counter suppression).
- Zigbee Specification, document 05-3474 (revision 21/22, public download from
  the Connectivity Standards Alliance): §2.2.5.1 (APS frame format and frame
  control), §3.3.1 (NWK general frame format and frame control), §3.6.7 (NWK
  information carried in MAC beacon payloads), §4.5.1 (auxiliary frame header
  used by NWK security). Section numbers refer to revision 21 and should be
  re-confirmed against the revision in use.
- CRC-16/KERMIT parameters and check value 0x2189 for ASCII "123456789" from the
  public "Catalogue of parametrised CRC algorithms" (reveng).

## Invariants

- Parsing never panics and never reads beyond the slice; all offsets are checked.
- Every loop is bounded: header IE skip ≤ `MAX_HEADER_IES` (16), NWK source-route
  relay list bounded by the relay count (≤ 255) and the slice length.
- `MacFrame::payload` never includes the MIC or FCS.
- The counter tables never grow beyond `N` entries; eviction is deterministic
  (least recently updated).
- No key, plaintext or encrypted payload is ever copied into a `Report`.

## Resource limits

- No heap. `Analyzer<N>` holds two `CounterTable<N>`; an entry is ~32 bytes
  (estimate), so RAM ≈ 2 × 32 × N + policy (~8 bytes). `Report` ≈ 300–400 bytes
  (estimate). Work per frame is O(frame length + N).

## Error model

`Error` (`#[non_exhaustive]`, `Copy`): `Truncated`, `ReservedFrameVersion`,
`ReservedAddressingMode`, `UnsupportedFrameLayout`, `TooManyInformationElements`,
`MalformedInformationElement`, `NwkReservedFrameType`, `ApsReservedDeliveryMode`,
`ApsUnsupportedFrameType`. The analyzer converts parse errors into findings.

## Dependencies / features

| Feature | Effect |
|---|---|
| `alloc`, `std` | reserved by template; `std` only adds `std::error::Error` compatibility through `core::error::Error` |
| `ieee802154-bridge` | optional `ieee802154 = "0.6.1"` + `byte = "0.2.4"`; differential header cross-check for 2003/2006 frames |

Core has zero non-dev dependencies. Dev: `proptest = "1"`.

## Licensing rationale

Independent implementation from IEEE 802.15.4 and Zigbee 05-3474 section
references; no code copied from Wireshark, KillerBee or other tools. `ieee802154`
is 0BSD (zero-clause BSD: permissive, but not on the pre-approved list in
`standards/licensing.md`) and is optional; flagged for human acknowledgement.

## Threat model

Input is attacker-controlled radio data. Risks: panics, unbounded loops, memory
growth, misleading findings, identifier leakage. Mitigations: checked parsing,
bounded tables, redacting `Debug` on addresses and extended PAN IDs, neutral
wording ("counter did not increase": replay *or* device state loss). Findings
from a single passive vantage point can be wrong (missed frames, multiple
sniffers, different key sequence numbers) and are labelled advisory.

## Synthetic examples

All addresses are synthetic (`0x0200_0000_0000_0001`-style extended addresses,
PAN `0x1A2B`). Example: Zigbee NWK data frame, MAC FC `0x8841`, seq `0x05`, dest
PAN `0x1A2B`, dest `0x0000`, src `0x0001`, NWK FC `0x0008` (data, version 2, no
security) → finding `NwkUnsecured`.

## Acceptance cases

- CRC-16/KERMIT("123456789") = 0x2189; CRC of empty input = 0; appending the
  little-endian CRC yields residue 0.
- Every MAC frame type/addressing combination of 2003/2006 decodes with the
  correct PAN ID presence; 2015 Table 7-2 combinations decode.
- Reserved addressing mode and frame version 3 → error → finding.
- Aux security header lengths for key id modes 0..3; MIC lengths per level.
- NWK header with IEEE addresses, multicast control and source route; truncated
  at every byte → `Truncated`, never panic.
- APS unicast/group/broadcast data, ack (both formats), command, extended header.
- Counter regression and repetition detection; capacity exhaustion evicts LRU.
- Beacon with association permit → `BeaconPermitJoin`.
- Proptest: arbitrary bytes never panic in parse and analyze.

## Validation status

NOT_RUN.
