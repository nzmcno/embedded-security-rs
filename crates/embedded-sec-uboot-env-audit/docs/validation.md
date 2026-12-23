# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo doc --no-deps
cargo +1.81 check
cargo build --target thumbv7em-none-eabihf
cargo build --target riscv32imc-unknown-none-elf
cargo +esp build --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_environment
cd fuzz && cargo +nightly fuzz run audit_environment -- -max_total_time=600
```

## Checks against a real tool

In a separate environment, with synthetic values only:

- Build blocks with `mkenvimage`, with and without the redundant flag, in both byte orders, and compare size, CRC
  and variables.
- With U-Boot's sandbox build: compare `printenv -a` text with the block; store a duplicate name and see which
  one counts; run the quoting cases of `tests/commands.rs` in both shells.
- Measure the stack at eight levels of `run`.

## Authored tests

- Unit (`src/`): CRC check value and split updates; flag schemes; size search; entries, end marker, text rules;
  name redaction; lexer; tables without duplicates; kernel parameter values; list capacity.
- `tests/image.rs`: stated, detected and wrong layouts; both byte orders; every selection row; truncation at every
  length; copies with different layouts; end marker; old data; odd entries; empty environment.
- `tests/settings.rs`: boot delay with each context; image checks; every setting on; harmless settings; text that is
  no listing; limit of the duplicate check.
- `tests/commands.rs`: each command class; commands without a finding; reach; roots; `run`; values set by scripts;
  cycles; depth, visit, set and lookup limits at the limit and one above.
- `tests/arguments.rs`: each kind of argument; hardened arguments; stages; references; circles; word limit.
- `tests/disclosure.rs`: a marker in every value never appears in `Debug` or `Display`.
- `tests/robustness.rs` (proptest): arbitrary text, command-like text, arbitrary images, valid blocks with arbitrary
  content.
- `fuzz/fuzz_targets/audit_environment.rs`.
