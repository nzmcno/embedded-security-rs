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
cargo run --example audit_rules
cd fuzz && cargo +nightly fuzz run audit_text -- -max_total_time=300
```

## Comparison with udev

In a virtual machine or on a test device of your own. `udevadm verify FILE` shows how a line is read, `udevadm test PATH` what the rules do with a device.

1. The rules in `tests/syntax.rs`: are the same lines ignored? With systemd 247, 254, 260 and with eudev.
2. A comment between continued lines, a blank behind the backslash, an empty line in a continued rule.
3. A carriage return at the end of the line, a single one, a NUL byte, a byte order mark, UTF-16.
4. Patterns `[^a]`, `[[:digit:]]`, `\*`, `a|`, and `-` at the start or end of brackets.
5. `MODE+="0666"`: ignored or used?
6. Two `GOTO` in one rule, two labels with the same name, a label in the same line as another key.
7. Substitutions: `$HOME`, `$attr`, `%c{2+}`, `$sys`, `$$`. What is left behind an unknown one?
8. Which characters of `$attr{serial}` and `$env{ID_SERIAL}` arrive in a command, and whether blanks in them divide arguments.
9. Double quotes around arguments with systemd and with eudev.
10. The kinds of device: `udevadm info --export-db` of a device against the table in `src/device.rs`.
11. Published rules of a distribution: read the findings and look for wrong ones.
12. Measure type sizes, stack and flash use on `xtensa-esp32s3-none-elf`, and update the README.

## Authored tests

- `src/lines.rs`: pieces, line numbers, continued rules, comments, longest rule, misleading characters.
- `src/rule.rs`: expressions, escapes, broken rules, wrong keys, attributes and operators, releases, number of expressions, modes, table of keys.
- `src/pattern.rs`: possible, impossible and complete matches.
- `src/device.rs`: table, kinds by name, subsystem and other conditions, jumps, severities.
- `src/value.rs`: meaning and place of substitutions, invalid ones.
- `src/command.rs`: words, names of programs, places, modes of `chmod`.
- `src/secret.rs`: secrets and harmless text.
- `src/input.rs`: `Debug`, ranks of directories, order of files.
- `src/finding.rs`: messages, full list, one finding for each rule.
- `tests/permissions.rs`: every kind of device, modes, accounts, tags, `static_node`, `chmod`, a device that is opened again.
- `tests/jumps.rs`: jumps with one, several and no conditions, missing labels, jumps that overlap, sections, limits.
- `tests/programs.rs`: programs, places, shells, inserted text, mounting, modules, units.
- `tests/other_keys.rs`: links, properties, attributes, options, conditions that never hold.
- `tests/syntax.rs`: encodings, hidden rules, continued rules, ignored rules, limits, capacity 0.
- `tests/files.rs`: order, replacement, names, number of files.
- `tests/typical.rs`: the typical files of the README.
- `tests/redaction.rs`: output for intact, damaged and truncated texts, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and rules, consistent counts, open memory is found behind any rules and in other spellings, order of files.
- `fuzz/fuzz_targets/audit_text.rs`: lines in range, consistent counts, open memory is found behind any text.

Every finding code occurs in the expected results.
