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
cargo run --example audit_firewall
cd fuzz && cargo +nightly fuzz run audit -- -max_total_time=300
```

## Comparison with a real router

On a test router of your own, or OpenWrt in a virtual machine, without real keys:

1. Syntax: write files with `;`, a backslash at the end of a line, a value over two lines, a repeated option, `option` and `list` for one name, a repeated section name and an empty value. Compare `uci show <file>` with the table "Syntax" in the specification.
2. Firewall: load the cases of `tests/firewall.rs` and compare with the output of `fw4 print` and its warnings. Check above all the empty policy, `proto 'all'` with a port, and the order of rules with `src '*'`.
3. Yes and no in `wireless`: try `on`, `yes` and `enabled` for `disabled` and `isolate`.
4. Audit the files of a fresh installation of each supported release and read every finding.
5. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: quotes, escapes, comparisons, parts, numbers, addresses.
- `src/reader.rs`: statements, line numbers, unreadable lines, misleading characters.
- `src/document.rs`: merged sections, capacity, repeated and unknown options, yes and no for each kind of file.
- `src/file.rs`: consistency of the tables.
- `src/ports.rs`: IP versions, port ranges, protocols, coverage.
- `src/firewall.rs`, `src/wireless.rs`, `src/uhttpd.rs`, `src/policy.rs`, `src/finding.rs`: abbreviations, zone names, narrow ranges, encryption words, listeners, outside names, messages, full list.
- `tests/syntax.rs`, `tests/wireless.rs`, `tests/firewall.rs`, `tests/services.rs`: complete lists of findings with their lines.
- `tests/redaction.rs`: output for intact and damaged files, searched for marks in every sensitive value.
- `tests/properties.rs`: no panic on arbitrary bytes, consistent counts and lines, comments without influence, open networks always found.
- `fuzz/fuzz_targets/audit.rs`: the same for lines and empty texts.
