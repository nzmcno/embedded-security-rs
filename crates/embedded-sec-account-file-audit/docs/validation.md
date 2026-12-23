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
cargo run --example audit_image
cd fuzz && cargo +nightly fuzz run account_files -- -max_total_time=300
```

## Checks against running software

No hardware is needed. In a disposable container or virtual machine with synthetic files:

1. Append the lines of `tests/findings.rs` to `passwd` and `group`, and compare `getent passwd <name>` on musl with "How the files are read" in the specification.
2. Repeat with glibc and with BusyBox built with `CONFIG_USE_BB_PWD_GRP`. Their behaviour is unknown today; record the results in the specification.
3. Create a hash with every scheme that `mkpasswd` offers, for a throwaway password, and check that the scheme is recognised. Do not commit the hashes.

## Authored tests

- `src/record.rs`: line ends, NUL, carriage return, numbers with overflow and unusual spellings, fields, comments.
- `src/password.rs`: states per file, every scheme, damaged hashes, limits of rounds, bcrypt cost, Argon2 parameters and salt length, nothing of the field kept.
- `src/finding.rs`: capacity 0 and 1, message format. `src/input.rs`: `Debug` output. `src/audit.rs`: names.
- `tests/findings.rs`: every finding with severity and line, most of them also absent; limits of lines, line length and file size.
- `tests/robustness.rs`: output of intact and damaged lines searched for text from the files; same output for different hashes, for equal and different hashes, and for costs in the same range; no panic and consistent reports for arbitrary bytes, account-like text and one changed byte; UID 0 modulo 2^32.
- `fuzz/fuzz_targets/account_files.rs`: report and visitor agree.

## Static review

By the author on 2026-12-23, reading only; see `../../../reports/agent-48.md`. An independent review has not taken place.
