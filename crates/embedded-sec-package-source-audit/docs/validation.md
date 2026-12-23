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
cargo run --example audit_sources
cd fuzz && cargo +nightly fuzz run audit_files -- -max_total_time=300
```

## Comparison with the package managers

On a test device of your own, with a repository of your own.

1. apt: `apt-config dump` with the texts in `src/apt/conf.rs`. Are damaged statements read in the same way? What do `#` behind a statement and a missing `;` do?
2. apt: `trusted=Yes`, `trusted=enable`, `Trusted: no` followed by ` yes`, two `Trusted` fields in a stanza.
3. apt: a line with only blanks between two fields. Does it end the stanza?
4. apt: a `signed-by` with a fingerprint, in Debian 13 and in unstable.
5. opkg of OpenWrt: `option check_signature 0`, `option force_checksum 0`, `option no_check_certificate`, `[trusted=yes]`, `src/gz/trusted`.
6. opkg of Yocto: `option check_signature` without a value and with `yes`; the same option twice; the order of files.
7. apk-tools 3: `allow-untrusted=no`, `--allow-untrusted` and comments in `/etc/apk/config`.
8. All: a carriage return, a NUL byte, a byte order mark.
9. The files of an image: read the findings and look for wrong ones.
10. Measure type sizes, stack and flash use on `xtensa-esp32s3-none-elf`, and update the README.

## Authored tests

- `src/text.rs`: lines, words, quotation marks, encodings.
- `src/input.rs`: order of files, files that replace others, first lines, form, `Debug`.
- `src/names.rs`: similar names, yes and no.
- `src/address.rs`: exposure, plain transport, the same place, logins.
- `src/place.rs`, `src/command.rs`: places, programs in commands.
- `src/apt/conf.rs`: forms of the manual, comments, directives, damaged statements, limits.
- `src/apt/settings.rs`: origins, paths of options.
- `src/finding.rs`: messages, full list, repeated findings, severities.
- `tests/opkg.rs`, `tests/apt_sources.rs`, `tests/apt_conf.rs`, `tests/apk.rs`: options, sources and values of each package manager.
- `tests/files.rs`: number, names, formats, encodings, limits, several package managers.
- `tests/typical.rs`: the typical files of the README.
- `tests/redaction.rs`: output for intact, damaged and truncated texts, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and likely texts, consistent counts, weak settings are found behind any text, order of files.
- `fuzz/fuzz_targets/audit_files.rs`: lines in range, consistent counts, weak settings are found behind any text.

Every finding code occurs in the expected results. 28 unit tests, 51 integration tests (5 of them property tests), 1 doc test, 1 fuzz target.
