# Report agent-19

Date: 2026-12-19. Capabilities: zigbee-metadata, lora-metadata (both P1,
CREATE, PORTABLE_NO_STD; acquisition EXTERNAL_HARDWARE because the ESP32-S3
has neither an IEEE 802.15.4 nor a LoRa radio). Validation: NOT_RUN. No cargo,
rustc, tests, examples or scripts were run; nothing is claimed to compile or pass.

## Research summary

Crate sources were downloaded from static.crates.io into a scratch directory
and read (not built). crates.io API queries: `ieee802154`, `zigbee`, `lorawan`.

- `ieee802154` 0.6.1 (rust-iot, 0BSD — LICENSE file inspected; `#![no_std]`):
  MHR codec via `byte::TryRead`. Rejects reserved code points with errors,
  ignores IEs and sequence-number suppression, `Frame::try_read` refuses
  secured frames and has an unchecked `bytes.len() - *offset - 2` in explicit
  footer mode, no FCS check, no Zigbee layers, mandatory `ccm`/`cipher` deps.
  Used only as an optional differential cross-check (`ieee802154-bridge`).
- `dot15d4-frame` 0.1.2 (MIT OR Apache-2.0, no_std): 802.15.4 frames incl. IEs;
  no Zigbee/findings. zigbee-rs, panweave, zigbee-bridge crates: full stacks
  with key handling, not analyzers.
- `lorawan` 0.9.0 (lora-rs; `license = "MIT"`, no LICENSE file in tarball;
  `#![no_std]`): `parse_with_factory` needs `AsMut` buffer + `CryptoFactory`,
  rejects MType 110/111; no policy/state. Not bridged.
- Negative search results are not proof of absence.

## Design decisions

- Both crates: zero runtime dependencies, borrowed views, const-generic
  bounded tables with deterministic LRU eviction, `Copy` reports, typed
  findings (code, severity, class Malformed/Weak/Advisory, small evidence).
- No key, MIC verification or decryption anywhere. Encrypted payloads stay
  opaque; identifiers (extended address, extended PAN ID, DevAddr, EUIs) have
  redacting `Debug`; frame/payload views print lengths only.
- Counter/nonce findings are worded neutrally (replay *or* state loss) and
  classed Advisory.
- Zigbee: MAC security metadata (level, key id mode, counter, key index), NWK
  aux header (key id, extended nonce, counter, key seq) used for per-source
  counter tracking keyed with key index / key sequence number; FCS mismatch
  disables tracking for that frame. 2015 IEs are length-skipped only.
- LoRa: FCnt classified by modular 16-bit distance with a policy gap (rollover
  safe); 1.1 NFCntDown/AFCntDown tracked separately; caller declares version
  (1.1 FOpts not parsed) and supplies the regional maximum MACPayload size.

## Static self-review (every file re-read as reviewer/compiler)

Fixed during review:
1. zigbee `tests/frames.rs`: wrong expected NWK header length (32 → 31,
   derivation added in a comment).
2. lora `phy.rs` test: rejoin type 1 at 23 octets yields `InvalidLength`, not
   `Truncated`; added a genuinely truncated case.
3. zigbee `MacFrame`/`NwkFrame`/`ApsFrame` derived `Debug` would print payload
   bytes; replaced with length-only manual `Debug` (security standard).
4. zigbee `tests/analyzer.rs`: mixed-length array-of-slices argument replaced
   by a `frame!` macro that slices each part (avoids relying on element
   coercion inference).
5. lora `tests/messages.rs`: `Report<'a>` borrowed temporaries
   (`a.analyze(&uplink_with_fcnt(..))` stored in `let r`) — would not compile;
   bound to locals. Const-array slices that outlive a statement now borrow
   local copies (zigbee and lora prefix tests) instead of relying on promotion.
6. lora `maccmd.rs` unit tests: missing `use std::vec::Vec` in a `no_std` crate.
7. lora example: frame bytes did not match the commented layout (17 → 16 octets).
8. lora `reader.rs`: an automated copy left a stray `#[test]`; file rewritten.
9. Spec RAM estimates aligned with docs (entry ~32 B zigbee; LoRa ~2.5 KiB
   example); LoRa spec error list updated with `UnknownMacCommand(u8)`.

Checked: imports used, exhaustive matches on all enums (finding code tables
cross-counted: 21 zigbee, 12 LoRa), no `unwrap`/`expect`/indexing on input in
non-test code (grep), MSRV 1.81 features only (`split_at_checked`,
`first_chunk`, let-else, `core::error::Error`), no let-chains, const fns use
only const-stable operations, `[None; N]` only on `Copy` element types,
disjoint-field borrows in eviction code, `Report<'a>` lifetimes tied to input
only, README/examples/tests use the actual API names.

## Unresolved issues / assumptions

- Zigbee 05-3474 section numbers (§2.2.5.1, §3.3.1, §3.6.7, §4.5.1) and the
  Zigbee beacon payload bit layout are from memory of revision 21; re-confirm.
- IEEE 802.15.4-2015 Table 7-2 PAN ID combinations implemented from memory of
  the standard; re-confirm against the text.
- 802.15.4-2003 secured frames are reported as not decoded (assumed different
  layout); APS addressing fields decoded only for data and data-format acks.
- 0BSD (optional `ieee802154`) is permissive but not on the pre-approved list:
  human acknowledgement needed; its transitive deps' licenses UNVERIFIED.
- `lorawan` license text UNVERIFIED (not a dependency).
- Proprietary LoRa MAC commands assumed to consume the remaining FOpts.
- LoRaWAN rejoin-request lengths (19/24) taken from 1.1; re-confirm.
- `ieee802154` 0.6.1 / `ccm`/`cipher` MSRV vs 1.81 unverified (bridge only).
