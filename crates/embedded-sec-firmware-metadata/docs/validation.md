# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps --all-features
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features sha2 --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_image
cd fuzz && cargo +nightly fuzz run parse_image -- -max_total_time=600
```

Also check MSRV with `cargo +1.81 check --all-features`.

## Hardware validation plan

1. Build a real ESP32-S3 IDF application, read the app partition back with
   `esptool read_flash`, and compare `parse_image` output with `esptool image_info`
   (field by field; checksum and hash status).
2. On-device: read the running partition through esp-hal flash APIs into a buffer
   (or stream `hashed_region` into the SHA peripheral) and call
   `check_appended_hash_with`; measure stack and time.
3. Confirm `ESP32S3_LOAD_REGIONS` does not flag segments of real IDF and esp-hal images.

## Authored tests

- Unit (`src/*.rs`): header field decoding and code-point round trips, segment count
  boundary 16/17, descriptor decoding/truncation/text validation, region containment
  boundaries, hand-derived minimal image checksum KAT (0xEB), checksum block boundaries,
  zero segments, `u32::MAX` segment length, overlap rules, finding list capacity 0/1.
- Integration (`tests/parse.rs`): typical synthetic S3 image, every-prefix truncation,
  specific truncation errors, magic/segment limits, appended hash via external SHA-256
  and (feature `sha2`) built-in verification, trailing bytes, descriptor absent/
  truncated/unterminated text.
- Integration (`tests/assess.rs`): every finding variant, clean image yields none,
  padding segments ignored, custom regions, bounded `FindingList`.
- Property (`tests/robustness.rs`): arbitrary bytes and mutated valid images never
  panic; length invariants hold.
- Fuzz (`fuzz/fuzz_targets/parse_image.rs`).
