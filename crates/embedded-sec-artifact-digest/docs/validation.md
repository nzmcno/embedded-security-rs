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
