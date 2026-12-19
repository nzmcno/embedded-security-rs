# reviewer-18: independent static review (wave 6)

Date: 2026-12-19. Method: I only read the code. I did not run cargo, rustc, tests, examples or scripts, and I made no state-changing git commands. Every "would compile" judgement below is an **estimate**, not a compilation result.

Assigned crates: `embedded-sec-zigbee-metadata`, `embedded-sec-lora-metadata`.

## embedded-sec-zigbee-metadata

Read: every file under `src/`, `tests/`, `examples/` and `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md` and `CHANGELOG.md`.

Definite errors fixed: **0**.

What I checked:
- **Frame control.** `src/mac.rs:179-241` reads:
  - bits 0-2 frame type, 3 security, 4 pending, 5 AR, 6 PAN ID compression;
  - 8 sequence-number suppression, 9 IE present;
  - 10-11 destination mode, 12-13 version, 14-15 source mode.
- **Bits 8 and 9 differ from the brief.** The brief put sequence-number suppression at bit 7 and IE present at bit 8. The code's bits 8 and 9 match IEEE 802.15.4-2015 §7.2.2 and the `ieee802154` 0.6.1 masks (`SEQ_NO_SUPPRESS = 0x0100`, `IE_PRESENT = 0x0200`). Bit 7 is reserved. Kept as is.
  - The 2015 test vector `tests/frames.rs:243` (FC 0xAB41) is consistent with bits 8 and 9.
- **PAN ID presence.** `src/mac.rs:508-534` matches every row of Table 7-2 and the 2006 rules. I checked all unit-test rows.
- **CRC.** `src/crc.rs` implements CRC-16/KERMIT (reflected 0x8408, init 0, no xorout).
  - The check value 0x2189 is cited.
  - I recomputed the single-byte value 0x1189 by hand.
  - The FCS is read little-endian.
- **Hand-recomputed test vectors.** Every FC, array length, `header_len` and aux-header length in `tests/frames.rs`, `tests/analyzer.rs`, `examples/analyze_frame.rs` and the unit tests:
  - 0x8841, 0xD849, 0x1809, 0x1841, 0x8000, 0x1D08, 0x1A48;
  - aux lengths 5/6/10/14 and 14 (NWK);
  - `header_len` 21, 13 and 31.
- **No panics on input.** All slicing goes through `Reader`, `get`, `split_at_checked` or `first_chunk`. Header IE skipping is capped at 16. Loops are bounded by the input length or by `N`.
- **API standards.**
  - `Error` is `#[non_exhaustive]`, `Copy`, and implements `Display` and `core::error::Error`.
  - The `Debug` output of EUI-64 and extended PAN ID is redacted, and the frame `Debug` prints lengths only.
  - README has the experimental notice; `docs/validation.md` says NOT_RUN; `THIRD_PARTY_NOTICES.md` lists every dependency.
- **`ieee802154` 0.6.1 bridge.** I checked it against docs.rs (`mac` index and `frame/header/struct.Header.html`) and against the crate source.
  - `<Header as byte::TryRead<'_>>::try_read(frame, ())` returning `byte::Result<(Header, usize)>` is correct.
  - The field names and types are correct, `Address::Short(PanId, ShortAddress)` / `Extended(PanId, ExtendedAddress)` with `.0` fields is correct, and the `FrameType as u8` cast is valid.
  - `Frame`, `FrameContent` and `FooterMode` are not used. That is deliberate: `Frame::try_read` with `FooterMode::Explicit` does an unchecked `bytes.len() - *offset - 2`. The claims in design.md about it are confirmed against the source.
  - The bridge unit-test vector (FC 0x9801) decodes the same way in both parsers.

Open issues:
- The MSRV of the bridge's transitive dependencies (`ccm` 0.4, `cipher` 0.3, `hash32-derive` 0.1) is unverified.
- The 0BSD acknowledgement is still pending.

## embedded-sec-lora-metadata

Read: every file under `src/`, `tests/`, `examples/` and `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md` and `CHANGELOG.md`.

Definite errors fixed: **1**.
- `src/reader.rs:16-19`: `pub(crate) const fn position` was used only by unit tests. Non-test builds would raise a `dead_code` warning, which fails the documented `cargo clippy --all-targets -- -D warnings`. Fix: added `#[cfg(test)]`, and recorded it in `CHANGELOG.md`.

What I checked:
- **MHDR** (`src/phy.rs:89-112`): MType is `raw >> 5` (000 join-request … 110 rejoin/RFU, 111 proprietary), Major is `raw & 0b11`, RFU bits are 4..2.
- **FCtrl** (`src/phy.rs:139-179`):
  - Uplink: ADR 7, ADRACKReq 6, ACK 5, ClassB 4, FOptsLen 3..0.
  - Downlink: FPending is bit 4, and bit 6 is reported as RFU.
- **Lengths:**
  - join-request 23 (1 + 8 + 8 + 2 + 4);
  - join-accept 17 or 33;
  - rejoin type 0/2 is 19 and type 1 is 24;
  - data minimum 12.
- **MAC command table.** The CIDs 0x02-0x0A and 0x0D, with their lengths for both directions, match LoRaWAN 1.0.4 §5.
- **Hand-recomputed test vectors:**
  - array lengths 19/16/14/13/23/33;
  - FPort offset 11 in `UPLINK`;
  - `mac_payload_len` 14;
  - the prefix thresholds (<12 fails on the MIC/FHDR, 12-14 fail on FOpts, ≥15 succeed);
  - the FCnt deltas: 11→0 is Decreased, 0→40000 is Jumped, 0xFFFE→1 is a delta of 3;
  - the DevNonce ring-buffer sequence;
  - the LRU eviction sequences.
- **No panics on input.** The code uses `split_first`, `split_at_checked`, `checked_sub` and `get`, and the iterator is fused and bounded by the FOpts length.
- **API standards.** `Error` is `#[non_exhaustive]` and implements `Display` and `core::error::Error`. `DevAddr`, `Eui64` and `Opaque` have redacting `Debug`. The README and example names match the API, and there are no runtime dependencies.

Open issues:
- There are no tests for rejoin type 2 or for an unknown rejoin type. Not a defect.
