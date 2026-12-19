# Specification: embedded-sec-lora-metadata

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD (acquisition is EXTERNAL_HARDWARE: ESP32-S3 has no LoRa/sub-GHz radio) |
| Status | SPECIFIED (later STATIC_REVIEWED, see `reports/agent-19.md`) |
| Validation | NOT_RUN |
| Owner | agent-19 |

## Problem

Operators of LoRaWAN deployments (and assessors they authorize) need to check
uplink/downlink PHYPayloads that a gateway, packet forwarder log or external
SX126x/SX127x receiver already captured:

1. Is the PHYPayload structurally valid (MHDR, FHDR, FOpts length, FPort rules,
   MIC presence, join-request / join-accept lengths)?
2. What cleartext metadata does it carry (message type, DevAddr, FCtrl bits,
   16-bit FCnt, FPort, cleartext MAC commands in FOpts for LoRaWAN 1.0.x,
   join-request identifiers)?
3. Does the metadata indicate problems under caller policy: MAC commands in both
   FOpts and FPort 0 (invalid), frame counters that did not increase per DevAddr
   (possible replay *or* device reset/state loss), DevNonce reuse per DevEUI,
   unknown major version, MACPayload larger than the caller-supplied regional
   maximum, proprietary or RFU message types?

## Non-goals

- MIC verification, decryption of FRMPayload/FOpts (1.1)/join-accept, session
  key derivation, AppKey/NwkKey handling. No key material enters the API.
- Transmission, join attempts, replay, or any active network interaction.
- Regional parameter tables (data rates, max payload per DR): the caller supplies
  the maximum MACPayload size `M` for the data rate in use.
- MAC commands carried in FRMPayload with FPort 0 (always encrypted).
- LoRaWAN 1.1-only MAC commands (ResetInd, RekeyInd, ADRParamSetupReq,
  ForceRejoinReq, RejoinParamSetupReq) and Class B commands: reported as
  `Unknown(cid)`; parsing of FOpts stops there because the length is unknown.
- Proprietary payload interpretation.

## Evidence of gap

Checked 2026-12-19. Crate sources downloaded from
`https://static.crates.io/crates/<name>/<name>-<version>.crate` and inspected
(no build, no execution). crates.io API query: `q=lorawan`. Negative search
results are not proof that no suitable crate exists.

| Crate | Version | URL | License | no_std evidence | What is missing |
|---|---|---|---|---|---|
| `lorawan` (lora-rs, originally ivajloip/rust-lorawan) | 0.9.0 | https://crates.io/crates/lorawan , https://github.com/lora-rs/lora-rs | `license = "MIT"` in Cargo.toml; no LICENSE file in the crate tarball (UNVERIFIED text) | `#![no_std]` in `src/lib.rs` | `parse_with_factory` requires `T: AsRef<[u8]> + AsMut<[u8]>` and a `CryptoFactory` (default features pull `aes`/`cmac`); returns `InvalidMessageType` for MType 110/111 (no proprietary/rejoin metadata); no FPort/FOpts policy, no counter or DevNonce tracking, no findings. Non-optional deps `generic-array`, `hex`. |
| `lorawan-encoding` | 0.6.2 | https://crates.io/crates/lorawan-encoding | MIT | not verified | Older release of the same codebase (2020). |
| `pamoja-lorawan` | 0.2.1 | https://crates.io/crates/pamoja-lorawan | MIT | described as no_std (not verified) | Device-side 1.0.x stack with MIC; no analyzer. |
| `lora-packet` | 1.1.0 | https://crates.io/crates/lora-packet | MIT | not verified | Decoder/encoder with MIC and key derivation; key handling is out of scope here. |

Decision: CREATE. A bridge to `lorawan` was considered and rejected: its parse
entry point couples parsing with a crypto-factory trait and a mutable buffer,
which would pull crypto types into a key-free metadata crate without adding
fields that the self-contained parser lacks.

## Public API (sketch)

```rust,ignore
pub fn parse_phy_payload(bytes: &[u8], version: LorawanVersion) -> Result<PhyPayload<'_>, Error>;
pub fn mac_commands(fopts: &[u8], dir: Direction) -> MacCommandIter<'_>; // Item = Result<MacCommand, Error>
pub struct Analyzer<const D: usize, const E: usize, const W: usize> { .. }
impl<..> Analyzer<D, E, W> {
    pub const fn new(policy: Policy) -> Self;
    pub fn analyze(&mut self, bytes: &[u8]) -> Report;
}
```

## Input/output formats

Input: one LoRaWAN PHYPayload (MHDR .. MIC), as delivered by a gateway (e.g. the
base64-decoded `data` field of a packet-forwarder `rxpk`, decoded by the caller).
Output: borrowed `PhyPayload<'a>` views and a `Copy` `Report`.

Sources (paraphrased, not copied): LoRa Alliance "LoRaWAN L2 1.0.4
Specification" (TS001-1.0.4, public download): §4.1 (PHYPayload/MAC message
formats), §4.2 (MHDR, MType and Major tables), §4.3.1 (FHDR, DevAddr, FCtrl
uplink/downlink bits, FCnt, FOpts), §4.3.2 (FPort values and the rule that MAC
commands cannot be in FOpts and in FPort 0 simultaneously), §4.4 (MIC),
§5 (MAC command table with CIDs and per-direction payload lengths), §6.2.4/§6.2.5
(join-request and join-accept layout and DevNonce semantics). LoRaWAN 1.1 (TS001-
1.1) §4.3.1.6 for FOpts encryption and §6.2.4.x for rejoin-request lengths. The
per-message maximum MACPayload sizes are in the "RP002 Regional Parameters"
document and are supplied by the caller.

## Invariants

- No panic, no out-of-bounds read; all multi-byte fields little-endian via
  `from_le_bytes`.
- FOpts length ≤ 15 by construction (4-bit field); MAC command iteration bounded
  by FOpts length (≤ 15 iterations).
- MIC is exposed as 4 opaque bytes and never verified.
- DevEUI/JoinEUI/DevAddr `Debug` output is redacted.
- Tables bounded by const generics; deterministic LRU eviction.

## Resource limits

No heap. `Analyzer<D, E, W>` RAM ≈ D × 16 B (FCnt entries) + E × (2 W + 32) B
(DevNonce windows) + policy; e.g. D = 64, E = 32, W = 8 → ~2.5 KiB (estimate).

## Error model

`Error` (`#[non_exhaustive]`, `Copy`): `Truncated`, `InvalidLength`,
`UnsupportedMajor`, `UnknownMacCommand(u8)` (FOpts iteration). Unknown MType values cannot occur (3-bit field fully
enumerated); RFU MType is a variant, not an error.

## Dependencies / features

Zero non-dev dependencies. Features `alloc`/`std` reserved by the template.
Dev: `proptest = "1"`.

## Licensing rationale

Independent implementation from the LoRaWAN specification section references.
No code copied from `lorawan`, ChirpStack, The Things Stack or Wireshark.

## Threat model

Input is attacker-controlled. Counter and nonce findings from a passive observer
are advisory: a decreased FCnt can be a replay *or* a device reset (ABP devices
without persisted counters); a repeated DevNonce can be a replayed join-request
*or* a device that lost its nonce state. Wording stays neutral.

## Synthetic examples

DevAddr `0x26_01_02_03` is a synthetic example; DevEUI/JoinEUI use
`02-00-00-00-00-00-00-01`-style values.

## Acceptance cases

- Unconfirmed data up with FOpts LinkCheckReq + LinkADRAns, FPort 1.
- FOptsLen > 0 with FPort 0 → `MacCommandsInFoptsAndPort0`.
- Join-request (23 bytes) fields; wrong length → `InvalidLength`.
- Join-accept 17 / 33 bytes accepted; other lengths → `InvalidLength`.
- Major ≠ 0 → finding `UnknownMajorVersion`.
- FCnt repeat/decrease/reset per DevAddr+direction, 16-bit wrap handled.
- DevNonce reuse within window; capacity eviction.
- MAC command lengths per CID and direction; Unknown CID stops iteration.
- Proptest: arbitrary bytes never panic.

## Validation status

NOT_RUN.
