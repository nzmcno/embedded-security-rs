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
12. A rule with `static_node=` behind a `GOTO` that always jumps, and one for `ACTION=="remove"`: which rights does the node have after the start?
13. `ATTR{idVendor}!="1209", GOTO="end"` for a device without `idVendor`, and the same with `DRIVER` and `DRIVERS`.
14. Measure type sizes, stack and flash use on `xtensa-esp32s3-none-elf`, and update the README.

## Authored tests

- `src/lines.rs`: pieces, line numbers, continued rules, comments, longest rule, misleading characters.
- `src/rule.rs`: expressions, escapes, broken rules, wrong keys, attributes and operators, releases, number of expressions, modes, table of keys.
- `src/pattern.rs`: possible, impossible and complete matches, literal characters.
- `src/device.rs`: table, kinds by name, path, subsystem and other conditions, certain devices, jumps, severities.
- `src/value.rs`: meaning and place of substitutions, invalid ones.
- `src/command.rs`: words, names of programs, places, redirections, modes of `chmod`.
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

Every finding code occurs in the expected results. 40 unit tests, 52 integration tests (5 of them property tests), 1 doc test, 1 fuzz target.

## Static review (independent)

Reviewer: reviewer-86. Date: 2026-12-23. By reading and by tracing expected results by hand. Nothing was compiled or executed; validation stays **NOT_RUN**.

**Checked:** all source, test, example and fuzz files for compile errors under Rust 1.81 (none found); jumps and labels; the table of devices and what each condition leaves; patterns; lines and expressions against udev(7) of systemd and of eudev; commands, shells and interpreters; the published rules of systemd as good examples; README, specification and texts of findings against the code.

**Fixed:**

- The entry `*:*` of the table matched every pattern with a star at its end. `KERNEL=="event*"`, `KERNEL=="ttyUSB*"` and `KERNEL=="js*"` were storage, High, and tests of the package would have failed.
- Too mild: `DRIVERS`, `TAGS`, `PROGRAM`, `ATTRS{bInterfaceClass}` and patterns such as `?*` counted as a choice of certain devices. `ATTR{idVendor}!=...` in front of `GOTO` counted as a restriction to USB. `KERNELS=="?*"`, `TEST=="/etc/own"` and `ATTR{[dmi/id]...}` turned "all devices" into "unknown". `KERNEL=="null|own"` was usually open.
- Not recognised: `ENV{DEVNAME}` with a directory, unusual names in subsystems such as `block`, 15 usual names, `chmod -R` on `/dev` or `/dev/input`.
- Silent apart from a Low: `static_node` in a rule for `ACTION=="remove"`. `uaccess` ignored static nodes.
- Silent or only Low: device text in the name of a script behind `sh`; scripts behind options with a value, such as `bash -o pipefail -c`; `php -r`; `. FILE`, `eval`, `... | sh` and leading redirections in a shell; `taskset` and similar; `chmod u+s`.
- `$env{ID_SERIAL}`, `$env{ID_MODEL}` and four others counted as cleaned text. They are Device now: High in a shell, Low in a link.
- Brackets with a backslash, `[=` or an open `[:` were read wrongly.
- `KERNEL==""`, `KERNEL=="/dev/sda"` and `DEVPATH=="/sys/..."` had no `UDEV-NEVER-MATCHES`.

One expected result was changed on purpose: `SUBSYSTEMS=="own"` does not name certain devices.

**Open:**

- That `static_node` takes effect whatever the conditions say follows from the published rules and from eudev's manual, but no manual says it directly.
- What `DRIVER!=...` and `DRIVERS!=...` do for a device without a driver is not documented.
- `SUBSYSTEMS=="usb"` or `ATTRS{idVendor}` alone also fit disks and keyboards. `MODE="0644"` is only Info then.
- `ENV{LD_PRELOAD}` and `ENV{PATH}`, devices named by number, code of `awk`, `sed` and `find -exec`, `env -S`, and files that a shell writes are not judged.
- Which `ID_*` properties are cleaned is still an assumption. For USB devices the new High can be too strict.
- Vendor nodes, such as those of graphics chips, `ipmi`, `mei`, `iio` and `firewire`, are unknown.
- The table takes `KERNELS` or `DEVPATH` with any digit as a certain place, also a broad one such as `DEVPATH=="/devices/pci0000:00/*"`.
