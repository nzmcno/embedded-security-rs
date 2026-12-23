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
cargo run --example audit_main_conf
cd fuzz && cargo +nightly fuzz run audit_text -- -max_total_time=300
```

## Comparison with BlueZ

On a test device of your own, without a real network or real paired devices. Start `bluetoothd --nodetach --debug --configfile=FILE`; it logs accepted and refused values. `input.conf` and `network.conf` have to be in the configuration directory.

1. A malformed line, a byte order mark, UTF-16, a setting before the first section: is the whole file ignored?
2. Values with a comment, a blank at the end, other letter case, empty, with an escape, for a word, a boolean and a number.
3. Numbers `010`, `0x10`, `-1` and `99999999999999999999` with a release up to 5.66 and one since 5.67, on 32 and 64 bits.
4. `ClassicBondedOnly` missing: 5.70 and 5.71 from upstream, and the packages of your distribution.
5. `Privacy=network` with 5.62 and 5.63. `AutoEnable` missing with 5.64 and 5.65.
6. A repeated key and a repeated section.
7. Which of `main.conf` and the stored settings of the adapter wins for the timeouts.
8. Measure type sizes, stack and flash use on `xtensa-esp32s3-none-elf`, and update the README.

## Authored tests

- `src/version.rs`: nearest release.
- `src/text.rs`: line breaks, kinds of lines, malformed files, misleading characters.
- `src/key.rs`: order of the keys, sections, first releases, names.
- `src/value.rs`: booleans, numbers in both ways, key sizes, words, privacy by release, lists of features.
- `src/finding.rs`: messages, full list.
- `tests/syntax.rs`: malformed files, sections, keys without effect, repeated keys, unusual bytes, line ends, capacity 0.
- `tests/main_conf.rs`: every judgement of `main.conf`, with refused spellings and limits.
- `tests/other_files.rs`: `input.conf` before and after 5.71, `network.conf`.
- `tests/versions.rs`: first release of each key, changed defaults, values that releases read differently, no version, versions out of range.
- `tests/typical.rs`: the typical files of the README.
- `tests/redaction.rs`: output for intact, damaged and truncated texts, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, a last `ClassicBondedOnly=false` is always reported.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts, nothing judged in a refused file.

Every finding code occurs in the expected results.
