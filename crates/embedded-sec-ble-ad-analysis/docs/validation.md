# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --doc
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example analyze_payload
cd fuzz && cargo +nightly fuzz run ad_parser -- -max_total_time=600
```

## Hardware validation plan

- Feed HCI LE (Extended) Advertising Report `Data` fields from an ESP32-S3
  receive-only observer (own test devices only) into `analyze`; compare with a
  host-side decoder on the same synthetic beacons.
- Measure `size_of::<Finding>()`, `size_of::<Summary>()` and stack high-water
  mark on `xtensa-esp32s3-none-elf`.

## Authored tests

- `src/ad_type.rs`: round trip of all 256 octets, Unknown mapping, UUID widths, OOB set.
- `src/iter.rs`: empty, zero terminator, two structures, length 1, truncated, overrun, non-zero padding, length 0xFF, Debug redaction, size_hint bound.
- `src/data.rs`: every decoded type, UUID list remainders (16/32/128), UTF-8 errors, wrong lengths, base UUID expansion, Debug redaction.
- `src/beacon.rs`: iBeacon exact/near-miss/other Apple type/other company; Eddystone UID (with/without RFU, non-zero RFU), URL (min/max), TLM plain/encrypted/unknown version, EID, unknown frame, empty frame.
- `src/analysis.rs`: legacy 31/32 boundary, duplicate Flags, reserved bits, capacity exhaustion (N=1, N=0), OOB High, name preference, malformed stop, Eddystone UUID not listed, extended cap, Display.
- `tests/public_api.rs`: end-to-end iBeacon, Eddystone-URL, near miss, UUID remainder, invalid UTF-8, padding, truncation, extended boundaries (0, 1, 31, 1649, 1650, 1651).
- `tests/proptest_never_panics.rs`: arbitrary input never panics; iterator bounds; AdType round trip.
- `fuzz/fuzz_targets/ad_parser.rs`: iterator, decode, classify and analyze on arbitrary input.

## Static review (independent)

- Reviewer: reviewer-02. Date: 2026-12-19. Method: reading only; nothing compiled or executed (Validation remains NOT_RUN).
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`; imports/paths, integer widths, borrow/lifetime rules (incl. `AddressList::iter` returning `impl Iterator + 'a`: `'a` is named in the bound, so the edition-2021 capture rule is satisfied), derives required by tests and containing types, `#[non_exhaustive]` construction/matching from integration tests, MSRV 1.81 APIs (`first_chunk`/`split_first_chunk` 1.77, `split_at_checked` 1.80, let-else, `core::error::Error`), `no_std` hygiene (no `std::` outside `cfg(test)`), panic paths (only constant indices into fixed-size arrays; checked slicing), hand re-derivation of every unit/integration test fixture length and expected value, doc-test in `lib.rs`, proptest 1.12 strategy support (8-tuple, `[u8; N]`, `Range<u128>`), README/docs API names.
- Fixes made:
  - `src/data.rs` test `uri_scheme_code`: Length 0x0A declared AD type + 9 data octets but only 8 followed, so `iter_ad` yielded `LengthOverrun` and the `unwrap()` would panic. Added the missing octet; expected `rest` is now `"//x.test"`.
- Open issues (not changed):
  - Derived `Debug` on `beacon::IBeacon`, `EddystoneFrame` (namespace/instance/EID/encoded URL octets) and `UuidList` (raw bytes), and therefore `Summary`'s `Debug`, prints beacon identifiers and payload octets. Package AGENTS.md says `Debug` must not print opaque payload octets; decide whether beacon identifiers count and redact if so.
  - Possible `clippy::needless_lifetimes` on `impl<'a> AdIter<'a>` (`src/iter.rs`) under newer Clippy with `-D warnings`; not a compile error.

## Follow-up (followup-01)

- Date: 2026-12-19. Validation: **NOT_RUN** (authoring only; nothing compiled or executed).
- Changed: manual redacting `Debug` for `IBeacon`, `EddystoneFrame`, `UuidList`, `UuidIter`
  (`src/beacon.rs`, `src/data.rs`); `impl AdIter<'_>` in `src/iter.rs`.
- New tests: `beacon::tests::{ibeacon_debug_redacts_identifiers, eddystone_debug_redacts_identifiers}`,
  `data::tests::debug_redacts_uuid_list_octets`,
  `tests/public_api.rs::summary_debug_does_not_print_beacon_identifiers`.
  Expected strings follow the `core::fmt::DebugStruct` output format
  (`Name { a: v, b: v }`; `finish_non_exhaustive` appends `..`).
