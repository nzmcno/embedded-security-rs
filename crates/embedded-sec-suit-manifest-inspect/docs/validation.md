# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
cargo tree -e normal --features sha2
cargo +1.81 check
cargo +1.81 check --features sha2
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run parse_and_assess -- -max_total_time=600
```

Run the tests with and without `sha2`: some expected lists differ.

Also check:

- `size_of::<Envelope>()` and `size_of::<Findings>()` against the README.
- The examples of draft-ietf-suit-manifest-38, read from the draft and not
  added to the repository. All of them should parse.
- An envelope written by another tool, for example `taylor`.
- Every key and algorithm number again when the RFC is published.

## Hardware validation plan

Pure data crate; no peripherals. On an ESP32-S3 board, parse a synthetic
envelope held in flash and record the stack high-water mark and the time of
`parse` and `assess`, with and without `sha2`.

## Authored tests

- 32 unit tests in `cbor`, `digest`, `error`, `finding`, `flow`, `names`,
  `sequence` and `sets`; one of them needs the feature `sha2`.
- `tests/parse.rs` (12): a 258-byte envelope written by hand with byte comments,
  and a builder that must reproduce it; every truncation; structure errors with
  their part; limits at the boundary and one above; severed sections; COSE_Sign.
- `tests/assess.rs` (32): every finding. Most tests compare the complete list, so
  an unexpected finding fails too.
- `tests/redaction.rs` (2): a marker in every string field, intact and with each
  byte damaged.
- `tests/never_panics.rs`: one test and 5 properties with arbitrary, mutated,
  truncated and spliced input; the listing and the findings must see the same
  commands, and a missing signature must always be reported.
- `fuzz/fuzz_targets/parse_and_assess.rs`: the same basic invariants.
- One documentation test in `src/lib.rs`.

Expected values are derived by hand from the drafts. The digest in the
hand-written envelope was computed with `shasum -a 256`. Nothing was compared with
another SUIT implementation.
