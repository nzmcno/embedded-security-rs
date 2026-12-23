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
cd fuzz && cargo +nightly fuzz run audit_files -- -max_total_time=300
```

## Comparison with the real programs

In a virtual machine that can be thrown away, one with each cron program. Replace the commands in the texts by ones that only write a line to a log.

1. Debian: a file in `cron.d` with one wrong line, and one without a line feed at the end. Does the whole file stop?
2. The same with cronie, BusyBox crond and dcron. Do the other lines go on? This is assumed for dcron.
3. BusyBox: `%`, `\` at the end of a line, `PATH = x` with blanks, settings with quotes, a carriage return, a backwards range, a file without a line feed. **All of this is second hand or assumed.**
4. dcron: `%`, backwards ranges, `cron.d` with and without an account, `/etc/crontab`.
5. Names in `cron.d` from `src/audit.rs`, test `names_in_cron_d`.
6. `crontab -n` of Debian and `crontab -T` of cronie with the time fields of `src/schedule.rs`.
7. Words of `src/shell.rs`: compare with `sh -c 'printf "[%s]\n" …'` in `dash`, `bash` and the shell of BusyBox.
8. Untouched `/etc/crontab` and `cron.d` of Debian, Fedora and OpenWrt: no High, no Medium.
9. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/finding.rs`: messages, codes, full line, full list. `src/input.rs`: `Debug`, accounts. `src/place.rs`: directories, own directory, parts of paths.
- `src/schedule.rs`: usual times, unreadable fields, times that never come, steps and days. `src/entry.rs`: lines with and without account, anacron.
- `src/setting.rs`: form, `PATH`, `HOME`, spelling. `src/secret.rs`: secrets, harmless text, settings.
- `src/shell.rs`: words, separators, redirections, substitutions, marks, limits. `src/program.rs`: tables, names, accounts, assignments. `src/download.rs`: requests. `src/judge.rs`: rights, checks, small helpers.
- `src/audit.rs`: names in `cron.d`, encodings, `%`, lines.
- `tests/commands.rs`: programs and scripts in writable places, behind each wrapper, other accounts, unclear commands, downloads, wildcards, outputs, other dangers, limits.
- `tests/files.rs`: characters, files that are not read, names, unreadable lines, accounts, times, `%`, joined lines, settings, anacron, long texts, `cron.allow` and `cron.deny`, more findings than room.
- `tests/typical.rs`: texts in the form of usual files, a careless file, and that every code occurs in the tests.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: arbitrary bytes and commands, a program in `/tmp` behind any harmless command, plain times.
- `fuzz/fuzz_targets/audit_files.rs`: places, counts and severities.

42 unit tests, 36 integration tests (4 of them property tests), 1 documentation test, 1 fuzz target. All expected results were worked out by hand.

## Static review (author)

Date: 2026-12-23, agent-98. Method: reading and tracing by hand. **Nothing was compiled or run.** What was found and fixed is in `../../reports/agent-98.md`.

Estimate, not a compilation result: about 70 % that the library compiles without a change, about 55 % for library and tests together.
