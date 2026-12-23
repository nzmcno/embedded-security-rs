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
cargo run --example audit
cd fuzz && cargo +nightly fuzz run audit -- -max_total_time=300
```

## Comparison with the real programs

On a test machine of your own, with sudo 1.9.17p2 and an older version, sudo-rs 0.2.16 and OpenDoas 6.8.2. Do not install the texts as rules; the tools can check a file by its name.

1. Run `visudo -c -f <file>` with the texts of `tests/files.rs`. Compare what is accepted and which line is named.
2. Run `cvtsudoers -f json <file>` with the texts of `tests/rules.rs`. Compare tags, run-as users and aliases for each command.
3. Above all: `CWD=` behind a tag, arguments with `=`, `\` at the end of a line inside arguments, `list`, an alias that is defined twice, `#include` with blanks in front.
4. Check `tests/defaults.rs` with `visudo -c -s -f <file>`: unknown options, wrong values, `+=` and `=`.
5. The same with the `visudo` of sudo-rs for the texts that give `SDO-NOT-SUPPORTED`, and for those that do not.
6. Run `doas -C <file>` with the texts of `tests/doas.rs`, with and without a command.
7. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: words, joined lines, arguments, labels, settings, starts of lines, characters, copies.
- `src/alias.rs`: negation, loops, depth, budget, capacity. `src/command.rs`: kinds, errors, later rules.
- `src/path.rs`: wildcards, directories. `src/programs.rs`: order of the table, rights, `sudoedit`, long arguments. `src/variables.rs`, `src/settings.rs`: order, classes, forms, minutes.
- `src/judge.rs`: severities, subjects. `src/secret.rs`: guesses. `src/include.rs`: order, depth, number of texts. `src/defaults.rs`: which setting counts.
- `src/doas.rs`: words, grammar. `src/policy.rs`: versions, `Debug` without names. `src/finding.rs`: messages, codes, full list.
- `tests/rules.rs`: everything, administrators, commands, wildcards, tags, environment, refusals, hosts, run-as users, versions, sudo-rs, secrets.
- `tests/defaults.rs`: each judged option, replaced settings, settings for some, effect on rules.
- `tests/files.rs`: characters, syntax, includes, directories, order, aliases, places, limits.
- `tests/doas.rs`: rights, commands, refusals, environment, errors.
- `tests/typical.rs`: the example, common mistakes, a small `doas.conf`, more findings than room.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts and places, output independent of names, full rights without a password are always reported.
- `fuzz/fuzz_targets/audit.rs`: places and counts.

40 unit tests, 46 integration tests (4 of them property tests), 1 documentation test, 1 fuzz target. Every finding code occurs in the expected results. All expected results were worked out by hand.
