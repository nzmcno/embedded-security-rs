# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
cargo tree -e normal,build --features sha2
cargo +1.81 check
cargo +1.81 check --features sha2
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run parse_and_assess -- -max_total_time=600
```

Run the tests with and without `sha2`: a few expected results differ.

Also check:

- **`AVB-TEST-KEY` from end to end.** No test does it, because the package holds no test key. Make a vbmeta image with
  `avbtool make_vbmeta_image --algorithm SHA256_RSA4096 --key testkey_rsa4096.pem` outside the repository and run the
  example with `sha2`.
- Images from avbtool for each algorithm, with hash, hashtree and chain descriptors: they must not give
  `HASH-MISMATCH`, `KEY-MALFORMED`, `HASHTREE-GEOMETRY`, `RESERVED-NONZERO`, `UNUSED-BYTES` or `VERSION-UNDERSTATED`.
- The output of `avbtool info_image` against `Debug` of this crate.
- `size_of::<VbmetaImage>()` and `size_of::<Report>()` against the README.

## Hardware validation plan

Pure data crate; no peripherals. On a board, read a synthetic vbmeta from flash and record the stack high-water
mark and the time of `parse_vbmeta` and `assess`, with and without `sha2`.

## Authored tests

- 19 unit tests in `algorithm`, `bytes`, `cmdline`, `error`, `finding`, `key` and `name`.
- `tests/parse.rs` (13): a structure written by hand, one from the builder, every truncation, fields outside
  their block, overflow, footers, damaged descriptors.
- `tests/assess.rs` (31): every finding except `AVB-TEST-KEY`. Most tests compare the complete list of codes, so
  an unexpected finding fails too.
- `tests/partitions.rs` (7): `coverage`, `compare_digest`, and the table with a digest from a unit test of AVB.
- `tests/redaction.rs` (3): a marker in every text and byte field, intact and with single bytes changed.
- `tests/never_panics.rs`: one test and 7 properties with arbitrary, changed, truncated and spliced input.
- `fuzz/fuzz_targets/parse_and_assess.rs`, and one documentation test in `src/lib.rs`.

Expected values were derived by hand from the format. Nothing was compared with avbtool or libavb.
