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
cargo run --example audit_texts
cd fuzz && cargo +nightly fuzz run audit_files -- -max_total_time=300
```

## Comparison with a real bus

On a test machine or in a container, with a bus of its own, never with the system bus of a device in use. Use dbus-daemon and dbus-broker, and note the versions.

1. Start the bus with the quiet main file of `tests/common/mod.rs` (other user and path). It must start.
2. For each text of `tests/format.rs` with `SYNTAX`, `ENTITY`, `NOT-BUSCONFIG`, `ELEMENT-UNKNOWN` and `ATTRIBUTE-UNKNOWN`: does the bus refuse it, skip the file, or skip a part?
3. The same for `RULE-CONFLICT`, `MEMBER-ALONE` and `VALUE` in `tests/rules.rs`.
4. A misspelled attribute next to `send_type="method_call"`: which calls pass?
5. `<deny send_destination=... send_interface=.../>` behind an allow for the destination: does a call without an interface pass?
6. Blanks around the text of `user` and `auth`, a comment inside of `listen`, CDATA.
7. A bus with no `policy` at all: who may own names and send?
8. `unix:tmpdir=` on Linux: is the socket abstract?
9. Compare the results of `lamco-dbus-tools` for the same rules.
10. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/value.rs`: references, comments and CDATA inside of texts, lengths, names, prefixes.
- `src/xml.rs`: elements, prefixes, errors, encodings, nesting.
- `src/text.rs`: encodings, misleading characters and their neighbours, secrets, comments.
- `src/item.rs`, `src/walk.rs`: names, places, what is left out.
- `src/rule.rs`: kinds of rules, values, for whom they are, which attributes cover others, order, limits.
- `src/address.rs`, `src/input.rs`: sockets, network addresses, temporary places, includes, `Debug`.
- `src/finding.rs`: messages, full list.
- `tests/rules.rs`: every finding about rules, for everybody and for one user, order in one file and between files, session bus.
- `tests/settings.rs`: addresses, authentication, user, type, limits, paths, AppArmor, includes, number of files.
- `tests/format.rs`: encodings, broken XML, entities, declarations, elements and attributes without a meaning, nesting, characters, secrets, comments.
- `tests/typical.rs`: the typical texts of the README and the texts of the example.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for values under other names, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and pieces, lines in range, consistent counts, a cut file always has a finding, a rule for everything is never overlooked, output independent of names.
- `fuzz/fuzz_targets/audit_files.rs`: two files, both kinds of bus, lines in range and consistent counts.

Every finding code occurs in the expected results. All of them were worked out by hand.

## Static review

Self-review by the author, agent-82, 2026-12-23: see `reports/agent-82.md` in the repository.
