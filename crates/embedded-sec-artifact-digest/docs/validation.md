# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo test --features sha512
cargo test --features legacy-sha1
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps --all-features
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features sha512,legacy-sha1 --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example hash_artifacts
```

Also check MSRV with `cargo +1.81 check --all-features` and that `cargo tree -d` shows a
single `digest` version.

## Hardware validation plan

Hash a 1 MiB flash region on an ESP32-S3 in 4 KiB chunks; compare with host
`sha256sum` of the same bytes read via `esptool read_flash`; measure throughput and stack.

## Authored tests

- Unit: hex round trip/case/errors (short buffer, wrong length, non-hex, `0x` prefix,
  multi-byte UTF-8), larger buffer untouched, ct equality, `from_slice` length,
  nibble mapping, limits exact and atomic, counter overflow, redacted `Debug`,
  `ArtifactId` boundaries 0/1/64/65 and invalid bytes.
- Integration `tests/known_answers.rs`: NIST SHA-256 "", "abc", two-block message
  (one-shot, chunked, split at byte 55); SHA-512 "abc" (`sha512`); SHA-1 "abc"
  (`legacy-sha1`); `io::Write` (`std`); `to_hex_string` (`alloc`).
- Integration `tests/manifest.rs`: push/get/verify outcomes, capacity 0/1, duplicates,
  limit boundaries (0, exact, +1), `ConstantTimeEq` re-export.
- Property `tests/properties.rs`: arbitrary chunking equals one-shot; hex round trip;
  `parse_hex` never panics.
- No fuzz target: no byte-format parser beyond strict hex (covered by property tests).

## Static review (independent)

- Reviewer: reviewer-09. Date: 2026-12-19. Static reading only; nothing compiled or run. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `Cargo.toml`, README, `docs/`, THIRD_PARTY_NOTICES (no `fuzz/`; documented as intentional).
  - sha2 0.10.9 / digest 0.10.7 against local registry sources: `Sha256`/`Sha512` aliases always present without default features; `Digest::{new, update, finalize, digest}` reached through `use sha2::Digest as _`; SHA-1 via fully qualified `sha2::Digest` calls (same `digest` 0.10 trait).
  - subtle 2.6.1 (local): `impl<T: ConstantTimeEq> ConstantTimeEq for [T]`, `From<Choice> for bool`; not gated by the disabled `std`/`i128` features.
  - Known-answer strings compared byte for byte with the NIST values: SHA-256("") e3b0c442…b855, SHA-256("abc") ba7816bf…15ad, SHA-256(56-byte two-block message) 248d6a61…06c1, SHA-1("abc") a9993e36…d89d, SHA-512("abc") ddaf35a1…a54ca49f (line continuation joins the two halves without whitespace).
  - Compile details: `#[cfg]` on `if let` statements and on struct-literal fields, partial moves out of `self` in `finalize`, reborrow `&'b mut [u8]` → `&'b str` in `encode_hex`, `std::io::Error::new(kind, Error)` (needs `core::error::Error + Send + Sync`), `const fn` constructors that move `ArtifactId` (no drop glue), proptest `any::<[u8; 32]>()` and regex strategy (`regex-syntax` enabled by proptest's `std` feature, checked in local proptest 1.12.0 Cargo.toml).
  - Limit/overflow tests re-derived (atomic update, `HasherLimits::new(0, 0)` order of checks, `Manifest<0>`).
- Fixes: none needed (no definite errors found).
- Open:
  - sha1 0.10.6 source is not in the local registry (only 0.11.0); API assumed identical to the other RustCrypto 0.10 hashes.
  - README estimate `Manifest<N>` ~`N * 112` bytes ignores the `Option` tag (likely ~120 bytes per slot); unmeasured either way.

## Follow-up (followup-02)

Date: 2026-12-19. Validation: **NOT_RUN**. Documentation only.

- `THIRD_PARTY_NOTICES.md`: added the expected transitive set for `sha2` 0.10.9, optional `sha1`
  0.10.x and `subtle`: digest, block-buffer, crypto-common, generic-array (MIT only), typenum,
  cfg-if, version_check (build-only), and cpufeatures/libc (host arches only). Licenses and
  `rust_version` come from the crates.io API. This set is unresolved until
  `cargo tree -e normal,build --all-features` is run. The crates.io API shows `sha1` 0.10.7
  (2026-07-10) as the latest 0.10.x, so the requirement `0.10.6` may resolve to it.
- README: the `Manifest<N>` estimate is now `N * (112..=120)` bytes plus one `usize`. It now counts
  the `Option` tag, which `N * 112` left out, and remains unmeasured. To check, compare it with
  `size_of::<Manifest<N>>()` on the host and on each target.
