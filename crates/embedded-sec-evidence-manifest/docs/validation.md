# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features sha2 --target riscv32imc-unknown-none-elf
cargo +esp build --features sha2 --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example build_manifest
cd fuzz && cargo +nightly fuzz run sha256sum_lines -- -max_total_time=300
# Interop spot check (host): write the sha256sum output of the example next to
# real files and run `sha256sum -c`.
```

## Hardware validation plan

Pure logic. On an ESP32-S3: build a `Manifest<16>` on the stack, stream its
canonical JSON into a `SliceWriter` and into the `sha2` hasher, measure stack
use, and compare the self-digest with a host computation over the same JSON.

## Authored tests

- Unit: `time.rs` (hand-derived RFC 3339 known answers incl. 2000-02-29,
  2100-03-01, 9999-12-31; out of range; broken-down fields; monotonic sweep),
  `text.rs` (policy accept/reject incl. traversal, `//`, leading `-`, control
  chars, max lengths), `model.rs` (entry validation, verify, duplicates,
  capacity, header validation, redacting Debug), `json.rs` (RFC 8785
  escapes, exact canonical string, empty manifest, buffer too small at every
  length, sink error), `sumfile.rs` (hex, round trip, rejections, line limit,
  fused error with line number, uppercase), `writer.rs`, `self_digest.rs`
  (equals SHA-256 of JSON; empty-message vector from FIPS 180-4 publications).
- Integration (`tests/manifest.rs`): build/serialize/parse/verify, tampering,
  determinism; proptest: sha256sum round trip, parser never panics, JSON with
  arbitrary printable sources.
- Fuzz: `fuzz/fuzz_targets/sha256sum_lines.rs` (parse → manifest → write →
  re-parse).
