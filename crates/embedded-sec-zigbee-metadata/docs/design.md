# Design

## Problem

Validate cleartext metadata of captured IEEE 802.15.4 / Zigbee frames and flag
weak or suspicious configurations without keys, decryption or transmission.
See `../../../specifications/zigbee-metadata.md`.

## Non-goals

Decryption, MIC verification, key handling, frame generation, ZCL/ZDO payload
decoding, 2015 multipurpose/fragment/extended layouts, IE contents, 2003 MAC
security, inter-PAN APS, 6LoWPAN/Thread.

## Evidence of gap (links, date checked)

Checked 2026-12-19 (sources downloaded from static.crates.io and read, not built):

- `ieee802154` 0.6.1 (0BSD), https://github.com/rust-iot/rust-ieee802.15.4 —
  `no_std` MHR codec; rejects reserved code points with errors; always reads a
  sequence number; ignores IEs; `Frame::try_read` refuses secured frames and
  subtracts `bytes.len() - *offset - 2` without a check in explicit-footer
  mode; no FCS check; no Zigbee layers; mandatory crypto deps (`ccm`, `cipher`).
- `dot15d4-frame` 0.1.2 (MIT OR Apache-2.0) — 802.15.4 reader/writer with IEs;
  no Zigbee layers or findings.
- zigbee-rs (`zigbee-core`, `zigbee-mac` 0.1.0), `panweave-*`, `zigbee-primitives`
  — protocol stacks with key handling, not analyzers.

Negative search results are not proof of absence.

## Public API

- Parsers: `parse_mac_frame(&[u8], FcsMode) -> Result<MacFrame, Error>`,
  `parse_beacon`, `parse_nwk_frame`, `parse_aps_frame`, `crc16_kermit`.
- Value types: `FrameControl`, `MacHeader`, `AuxSecurityHeader`, `MacSecurity`,
  `BeaconInfo`, `ZigbeeBeaconPayload`, `NwkHeader`, `NwkSecurityHeader`,
  `ApsHeader`, `ExtendedAddress`/`ExtendedPanId` (redacting `Debug`).
- Analysis: `Policy`, `Analyzer<const N>`, `Report`, `Findings`, `Finding`,
  `FindingCode` (with `severity()`, `class()`, `description()`), `Evidence`.
- State: `CounterTable<const N>` (public for reuse and inspection).
- Feature `ieee802154-bridge`: `ieee802154_bridge::cross_check_header`.

## Input/output formats

Input is one PSDU starting at the frame control field; the caller states with
`FcsMode` whether the last two octets are the FCS. Outputs borrow the input
(`MacFrame<'a>` etc.) or are `Copy` metadata (`Report`), never payload copies.

Layer chaining in `Analyzer::analyze`:

1. MAC parse; parse errors become `Mac*` findings (raw code points as evidence).
2. FCS mismatch → finding; counter tracking disabled for that frame.
3. MAC security: level 0 / level 4 findings; MAC frame counter tracked per
   source (extended address, or short address + PAN) and key index.
4. Only cleartext payloads continue (security disabled or MIC-only levels).
5. Beacon (2003/2006 only) → superframe + Zigbee payload; association permit
   finding.
6. Data (if `decode_nwk` and no 2015 payload IEs) → NWK. NWK-secured frames:
   counter tracked per source (aux source IEEE, else NWK source IEEE, else short
   address + PAN) and key sequence number. Unsecured: `NwkUnsecured` and APS
   decoding for data frames.

## Invariants

- No panic on any input (checked reads via an internal `Reader`, `get`,
  `split_at_checked`, `first_chunk`, saturating arithmetic).
- Loops bounded by input length, `MAX_HEADER_IES = 16`, relay count ≤ 255,
  table capacity `N`.
- `MacFrame::payload` excludes header IEs, MIC and FCS.

## Resource limits (estimates)

`size_of::<Option<Entry>>()` ≈ 32 bytes (key enum with u64 payload + u32 counter
+ u32 tick + discriminants; estimate) → `Analyzer<N>` ≈ 64·N + 16 bytes.
`Report` ≈ 300–400 bytes. Not measured.

## Error model

`Error` is `Copy`, `#[non_exhaustive]`, implements `Display` and
`core::error::Error`. Reserved code points that make the layout unknown
(frame version 3, addressing mode 1, NWK frame type 2, APS delivery mode 1) are
errors at the parser level and findings at the analyzer level. Code points
that do not change the layout (unknown NWK protocol version, security levels,
key identifiers) are decoded and reported.

## Dependencies and features

Core: none. Optional `ieee802154` + `byte` for the bridge only (it uses
`<ieee802154::mac::Header as byte::TryRead<'_>>::try_read(frame, ())`, verified
against the 0.6.1 source). Dev: `proptest`. Fuzz: `libfuzzer-sys` in a separate
package.

## Threat model

Adversarial radio input: panics, unbounded loops and memory growth are
prevented by construction; identifiers are redacted in `Debug`; findings use
neutral language. A passive single-point observer can produce false counter
findings (missed frames, key switch without key sequence change visible,
multiple capture points), so these are `Advisory`. The analyzer is not a
replay-protection mechanism.

## Open questions

- Zigbee section numbers (§3.6.7 beacon payload, §4.5.1 aux header) and the
  beacon payload bit layout should be re-confirmed against revision 22/23.
- Whether APS command frames carry group addresses in some revisions (this
  crate decodes addressing fields only for data and data-format ack frames).
- 0BSD acknowledgement for the optional bridge dependency.
