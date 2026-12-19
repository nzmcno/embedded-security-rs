# Design

## Problem

Validate cleartext LoRaWAN PHYPayload metadata captured by authorized
infrastructure and flag invalid or suspicious patterns without keys. See
`../../../specifications/lora-metadata.md`.

## Non-goals

MIC verification, decryption, key derivation or storage, regional parameter
tables, transmission, join attempts, proprietary payload interpretation,
LoRaWAN 1.1 / Class B MAC command payloads.

## Evidence of gap (links, date checked)

Checked 2026-12-19 (sources downloaded from static.crates.io and read, not built):

- `lorawan` 0.9.0 (lora-rs; `license = "MIT"`, no LICENSE file in the tarball),
  https://github.com/lora-rs/lora-rs — `#![no_std]`; `parse_with_factory`
  requires `T: AsRef<[u8]> + AsMut<[u8]>` and `F: CryptoFactory`; returns
  `InvalidMessageType` for MType 110/111; no policy, counter or nonce tracking.
- `lorawan-encoding` 0.6.2 (older release of the same code), `pamoja-lorawan`
  0.2.1 and `lora-packet` 1.1.0: stacks/codecs with MIC and key handling.

Negative search results are not proof of absence.

## Public API

- `parse_phy_payload(&[u8], LorawanVersion) -> Result<PhyPayload<'_>, Error>`.
- `PhyPayload::{JoinRequest, JoinAccept, Data, RejoinRequest, Rfu, Proprietary}`;
  `DataMessage` (`fopts_commands()`), `JoinRequest`, `RejoinRequest`, `Mhdr`,
  `MType`, `FCtrl`, `FPortKind`, `Direction`.
- `mac_commands(&[u8], Direction) -> MacCommandIter` yielding
  `Result<MacCommand, Error>`, fused after the first error.
- `DevAddr`, `Eui64`, `Opaque` with redacting `Debug`.
- `Policy`, `Analyzer<const D, const E, const W>`, `Report<'a>`, `Findings`,
  `Finding`, `FindingCode` (`severity()`, `class()`, `description()`),
  `Evidence`, `MacCommandList`.
- State: `FcntTable<const D>`, `DevNonceTable<const E, const W>` (public).

## Input/output formats

Input: one PHYPayload (MHDR … MIC). `Report<'a>` borrows it; payload bytes are
wrapped in `Opaque` so `Debug` prints lengths only.

Analysis order: parse (errors → `Malformed`/`UnknownMajorVersion`); per variant:
data → regional size, FPort rules, FOpts MAC commands (1.0.x only), FCnt;
join-request → DevNonce window; RFU → `RfuMessageType`; proprietary →
`ProprietaryMessage` (policy).

FCnt streams: uplink; downlink (1.0.x); NFCntDown (1.1, FPort 0/absent) and
AFCntDown (1.1, FPort > 0). Classification uses modular 16-bit distance:
0 → repeated; 1..=gap → increased (covers rollover); otherwise decreased if
numerically lower, else jumped. The table follows the new value after a
decrease or jump so that one reset yields one finding.

## Invariants

- No panic: `split_first`, `split_at_checked`, checked subtraction, `get`.
- FOpts ≤ 15 octets (4-bit length), MAC command iteration ≤ FOpts length.
- Tables never exceed `D`/`E` entries; nonce windows never exceed `W`.

## Resource limits (estimates)

`Option<FcntEntry>` ≈ 16 bytes; `Option<NonceEntry<W>>` ≈ 2W + 32 bytes on a
32-bit target. `Report` ≈ 150–200 bytes. Not measured.

## Error model

`Error::{Truncated, InvalidLength, UnsupportedMajor, UnknownMacCommand(u8)}`,
`Copy`, `#[non_exhaustive]`, `Display`, `core::error::Error`. The analyzer never
fails.

## Dependencies and features

None at runtime. Dev: `proptest`. Fuzz: `libfuzzer-sys` (separate package).

## Threat model

Adversarial input; bounded parsing and state; identifiers redacted in `Debug`;
neutral wording because a passive observer cannot distinguish replay from
device resets or missed frames. Not a replay-protection mechanism: network
servers must enforce counters with the session keys they hold.

## Open questions

- Whether to add DevNonce monotonicity checks for 1.0.4/1.1 (counter-based
  DevNonce) behind a policy flag.
- Rejoin-request lengths are taken from LoRaWAN 1.1; confirm against the
  revision in use.
