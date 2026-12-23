# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example match_inventory
cd fuzz && cargo +nightly fuzz run version_parse -- -max_total_time=300
```

## Hardware validation plan

Pure logic, no peripherals. On an ESP32-S3, match a `const` advisory table in flash against
a small inventory, compare the summary with a host run of the same data, and measure time
and stack use.

## Authored tests

- Unit, `error.rs`: `Display` text and error sources.
- Unit, `semver.rs`: §9 and §10 examples, every malformed-version error, `u64` and length
  boundaries, long numeric identifiers, build metadata.
- Unit, `record.rs`: range type mapping, package naming, `const` construction.
- Unit, `range.rs`: the `"0"` and `*` special values, events at the same version, repeated
  `introduced`, several limits, structural errors.
- Unit, `matcher.rs`: evidence, exact work-budget costs, buffer capacities 0 and 2,
  saturating counters.
- `tests/semver_precedence.rs`: all §11 orderings over every pair. Property tests: agreement
  with an independent model, total order consistent with `Eq`, `PartialOrd` and `Hash`,
  round trip, no panics.
- `tests/osv_evaluation.rs`: the SemVer-evaluable schema examples, versions equal to
  `introduced`, `fixed`, `last_affected` and `limit`, unsorted events. Property tests:
  agreement with a step-by-step transcription of the schema algorithm, reported bounds
  enclose the version, no panics.
- `tests/matching.rs`: several ranges, wildcard and package-less entries, every
  `Indeterminate` reason, withdrawn handling, summary counts, buffer overflow, caller stop,
  work budget.
- Fuzz, `version_parse`: parse two versions, check ordering symmetry and consistency with
  range evaluation.
