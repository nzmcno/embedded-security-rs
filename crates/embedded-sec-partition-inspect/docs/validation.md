# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps --all-features
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features md5 --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_table
cd fuzz && cargo +nightly fuzz run parse_table -- -max_total_time=600
```

Also check MSRV with `cargo +1.81 check --all-features`.

## Hardware validation plan

1. Generate tables with `gen_esp32part.py` from IDF's built-in CSVs (single factory,
   two OTA, custom) and compare `parse_table` + `inspect` with the tool's own checks.
2. On an ESP32-S3, read 0xC00 bytes at 0x8000 via esp-hal flash APIs, run `inspect`,
   and measure stack use; compare the MD5 result with the ROM MD5 helper.

## Authored tests

- Unit: type/subtype round trips for all 65536 pairs, OTA slot mapping, entry decoding,
  label rules (empty, 16 chars, non-printable, padding), u64 end, overlap rules,
  empty table, MD5 record handling, structural errors, 95-entry boundary, finding list.
- Integration `tests/parse.rs`: documented layouts, external MD5 match/mismatch,
  `md5` feature verification, sector-sized input, short terminated input, truncation,
  missing terminator, invalid magic, duplicate MD5, 95 entries + MD5 without terminator,
  custom/unknown code points.
- Integration `tests/inspect.rs`: every finding variant and documented layouts clean.
- Property `tests/robustness.rs`: arbitrary bytes and arbitrary valid-magic entries never
  panic; code-point round trip.
- Fuzz `fuzz/fuzz_targets/parse_table.rs`.

## Static review (independent)

- Reviewer: reviewer-09. Date: 2026-12-19. Static reading only; nothing compiled or run. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/` (incl. `common/mod.rs`), `examples/`, `fuzz/`, `Cargo.toml`, README, `docs/`, THIRD_PARTY_NOTICES.
  - Entry layout: 32 bytes, magic 0x50AA little-endian (bytes `AA 50`), type @2, subtype @3, offset u32 LE @4, size u32 LE @8, label[16] @12, flags u32 @28 (bit 0 encrypted, bit 1 readonly). MD5 record: magic 0xEBEB, 14 bytes 0xFF, 16-byte MD5 at 16..32 over all preceding slots (`slot * 32` bytes). End marker: first four bytes 0xFF. 0xC00 table → 96 slots, at most 95 entries. Matches the bootloader rules (`flash_partitions.c`) as described in the crate's notes.
  - md-5 0.10 API (`md5::{Digest, Md5}`, `Md5::digest(..).as_slice()`); Cargo feature `md5 = ["dep:md-5"]` does not clash with the library name `md5`.
  - Compile details: const-pattern matching on `ENTRY_MAGIC`/`MD5_MAGIC`, `[None; OTA_APP_SLOTS as usize]` (Option<u8>: Copy), assignment to `*seen` inside `match *seen`, `<[u8]>::len` as a fn item, `Vec<[u8; 32]>::concat()`, `&raw(..)` in unit tests (parsed as a call, not raw-borrow syntax, because no `const`/`mut` follows), private items not used from `tests/`.
  - Every expected finding vector in `tests/inspect.rs` re-derived by hand (entry-phase findings, then pair findings, then layout, then MD5), including slot numbers, offsets/ends (e.g. 0x3F_F000 + 0x2000 = 0x40_1000; 0xFFFF_F000 + 0x2000 = 0x1_0000_1000) and the bounded-list count (3 findings).
- Fixes: none needed (no definite errors found).
- Open:
  - `docs.rs/md-5/0.10.6` was not re-fetched; API confirmed from knowledge of md-5 0.10 and the local `digest-0.10.7` `Digest` trait (md-5 0.10.6 source is not in the local registry).
  - Newer ESP-IDF subtypes (e.g. TEE-related app/data subtypes in master) decode as `Unknown` with an Info finding, as documented.
  - THIRD_PARTY_NOTICES omits non-`digest` transitive RustCrypto crates.

## Follow-up (followup-02)

Date: 2026-12-19. Validation: **NOT_RUN**. Documentation only.

- `THIRD_PARTY_NOTICES.md`: added the expected transitive set for `md-5` 0.10.6
  (`default-features = false`): digest, block-buffer, crypto-common, generic-array (MIT only),
  typenum, cfg-if and version_check (build-only). `md-5` 0.10.6 has no `cpufeatures`/`libc` edge.
  Licenses and `rust_version` come from the crates.io API. This set is unresolved until
  `cargo tree -e normal,build --features md5` is run.

## Coordinator text scan (E0716)

Date: 2026-12-23. Validation: **NOT_RUN**.

- `tests/parse.rs` and `src/table.rs` (`max_entries_boundary`): `parse_table(&table(..))`
  returned a `PartitionTable<'_>` borrowing a temporary `Vec` that was dropped at the end of
  the `let`. The earlier static review missed this. Fixed by binding the bytes first.
