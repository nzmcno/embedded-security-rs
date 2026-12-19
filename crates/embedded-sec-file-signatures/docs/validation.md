# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example triage
# Fuzzing (nightly, cargo-fuzz), from this package directory:
cargo +nightly fuzz run identify -- -max_total_time=600
```

## Hardware validation plan

1. Build for `xtensa-esp32s3-none-elf`; record `.rodata` size of
   `BUILTIN_RULES` and `.text` of `identify`.
2. Measure cycles of `identify` on a 1 KiB buffer.
3. Cross-check identification of synthetic and project-owned sample files
   against `file(1)` on a host (comparison only; no data copied).

## Authored tests

- `src/rule.rs`: confidence order and Display, format names, exact pattern
  bounds, masked pattern and mask-length mismatch, empty/overflowing
  patterns, rule with all patterns and validator, rule Debug.
- `src/builtin.rs`: builtin table passes `validate_rules`; ELF, PE (bounds,
  truncated window, huge `e_lfanew`), ESP header and Intel HEX validators.
- `src/identify.rs`: PNG, empty input, caller tie-break, caller-only mode,
  PE+MZ listing, inspection limit, `validate_rules` error variants.
- `src/error.rs`: Display contains rule index.
- `tests/public_api.rs`: every built-in format from synthetic headers, PE/MZ
  fallback, UF2 end magic and limit, ESP plausibility, near misses → Unknown,
  caller rules with masks, builtin table validity; proptests: never panics +
  best-match consistency, bytes beyond the limit ignored, known prefix with
  random tail.
- `fuzz/fuzz_targets/identify.rs`: no panic, bounded inspection, best-match
  consistency.
