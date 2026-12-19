# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --features sha2 --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_sector
cargo +1.81 check --features sha2
cd fuzz && cargo +nightly fuzz run parse_sector -- -max_total_time=600
```

## Hardware / real-artefact validation plan
- Sign a test application with a throw-away test key (`espsecure sign_data --version 2` or
  `espsign`) on a host; check that `SignatureSector::parse` reports slot 0 valid, that
  `image_digest()` equals the SHA-256 of the padded image content, and that `key_digest()`
  equals `espsecure digest_sbv2_public_key` output.
- Read the signature sector from a development board's flash (authorised device) and compare.

## Authored tests
- Unit: error display; CRC RevEng check value, empty input, all single-bit flips; block field offsets, length boundaries (0, 1215, 1216, 1217), check ordering, every CRC-range flip, reserved/padding reporting, Debug summary; sector valid/erased/invalid mix, independence of slots, length boundaries (3647, 3648, 4096, > 4096), dirty padding.
- `tests/parse.rs`: CRC KAT, image + appended sector, three blocks in order, every error variant, partially erased slot.
- `tests/properties.rs` (proptest): parsers never panic; single-byte corruption always rejected; mutation affects only the touched slot.
- `tests/key_digest.rs` (feature `sha2`): digest covers key material only; `find_key_digest` slot index.
- `fuzz/fuzz_targets/parse_sector.rs`: no panic + invariants on arbitrary bytes.

## Static review (independent)

- Reviewer: reviewer-15. Date: 2026-12-19. Static reading only. No cargo, rustc, tests, examples or fuzzers were run, so Validation stays **NOT_RUN**.
- Checked: every file in `src/`, `tests/` (including `tests/common`), `examples/`, `fuzz/`, plus `Cargo.toml`, README, `docs/`, THIRD_PARTY_NOTICES. Areas covered:
  - `split_first_chunk` (1.77) and the late-bound `take::<N>` turbofish.
  - `*take::<1>(..)?` destructuring precedence.
  - Derives on `&[u8; 1216]` fields.
  - The `valid_blocks` RPIT. The closure captures the `Copy` sector, not `&self`.
  - `&format_args!(..)` passed inline to `DebugStruct::field`. This is valid: the temporary is consumed within the statement and is never stored.
  - Integration tests use only the public API.
- Layout checked against the ESP-IDF ESP32-S3 Secure Boot v2 guide, fetched 2026-12-19:
  - The block is 1216 bytes.
  - Offsets: 0 magic `0xE7`; 1 version `0x02`; 2 reserved (2 bytes, not 3); 4 SHA-256 (32); 36 modulus (384); 420 exponent (4); 424 R (384); 808 M′ (4); 812 signature (384); 1196 CRC32 over bytes 0..1196; 1200 padding (16).
  - The eFuse key digest is SHA-256 over bytes 36..812 (776 bytes).
  - There are up to 3 blocks. Unused sector space is `0xFF`.
- Other checks:
  - The CRC-32/ISO-HDLC algorithm (reflected 0xEDB88320, init and xorout 0xFFFFFFFF) gives the check value 0xCBF43926.
  - `sha2` 0.10 API, against the local `sha2-0.10.9`, `digest-0.10.7` and `generic-array-0.14.7` sources: `Digest::digest(impl AsRef<[u8]>) -> GenericArray<u8, U32>`, and `.into()` to `[u8; 32]` exists (`From` under `relaxed_coherence`, otherwise `Into`).
- Fix made: the `Cargo.toml` comment and `docs/design.md` said sha2 0.10 had "MSRV 1.72, edition 2021". The local source says edition 2018, no `rust-version`, README MSRV 1.41. Corrected.
- Open issues:
  - "Version `0x03` = ECDSA" is not stated on the ESP32-S3 page. That page lists only `0x01` (v1) and `0x02` (v2). Verify against the ESP-IDF `esp_secure_boot.h` header.
  - The derived `Debug` of `SignatureSector` prints the whole borrowed slice, up to 4096 bytes. That data is public, but the output is verbose.
  - `Slot` is not `#[non_exhaustive]`.

## Follow-up (coordinator)

- `SignatureSector` derived `Debug` (printed up to 4096 raw bytes) replaced
  with a summary `Debug` (length + slot states); test `debug_is_a_summary`.
- `Error::UnsupportedVersion` docs: the `0x03` = ECDSA statement is marked
  unverified. Not compiled, not run. Validation: NOT_RUN.

## Follow-up (followup-03)

Validation: NOT_RUN. Static edit only; nothing was compiled or executed.

- Resolved the reviewer-15 open item: `Slot` (`src/sector.rs`) is now
  `#[non_exhaustive]`. In-crate matches (`SignatureSector::valid_blocks`,
  `find_key_digest`, the `Debug` impl and unit tests) are unaffected.
- `examples/inspect_sector.rs` gained a wildcard arm in its `match slot`;
  the README example and the `rust,ignore` doc snippet on `SignatureSector`
  were updated the same way.
- Integration tests (`tests/parse.rs`, `tests/properties.rs`) and the fuzz
  target use only `let Slot::Valid(b) = … else`, `if let`, `==` and
  `is_valid()`, all of which remain valid for a `#[non_exhaustive]` enum.
- Run later: `cargo build --examples`, `cargo test` and the commands listed
  above.
