# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
cargo +1.81 check
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run parse_and_lookup -- -max_total_time=600
```

Also check:

- `size_of::<Crl>()` and `size_of::<Findings>()` against the README estimates.
- Output for a locally generated test CRL against `openssl crl -inform DER -text`,
  including one delta and one indirect CRL.

## Hardware validation plan

Pure data crate; no peripherals. On an ESP32-S3 board, parse a synthetic CRL
held in flash and record the stack high-water mark and the time per entry for
`parse_crl`, `lookup` and `assess` with sorted and unsorted entries.

## Authored tests

- Unit tests in `der`, `error`, `integer`, `oid`, `time`, `name`, `extension`,
  `crl`, `lookup` and `finding`.
- `tests/parse.rs`: a 184-octet CRL written by hand with byte comments, and a
  builder that must reproduce it; versions; the 2049/2050 boundary; truncation
  at every offset of the CRL, the TBS content, an entry, an extension and four
  extension values; trailing data; long-form, non-minimal, indefinite and
  oversized lengths; non-minimal and empty integers; duplicates; limits.
- `tests/lookup.rs`: every caveat; canonical serials; indirect CRL attribution
  and inheritance; names in another string type; entry selection.
- `tests/assess.rs`: every finding present, and all absent for a clean CRL;
  time boundaries with and without skew; duplicate check budget.
- `tests/never_panics.rs`: arbitrary, mutated, truncated and spliced input;
  listed serials are always found.
- `fuzz/fuzz_targets/parse_and_lookup.rs`: no panic, and an unverified CRL never
  yields `NotListed`.

Expected values are derived by hand from RFC 5280 and X.690 in comments. They
have not been cross-checked against another implementation.
