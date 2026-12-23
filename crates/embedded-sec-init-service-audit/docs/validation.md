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
cd fuzz && cargo +nightly fuzz run init_files -- -max_total_time=300
```

## Checks against running software

No hardware is needed. In a disposable virtual machine with a BusyBox image and synthetic files:

1. BusyBox init: an entry with a backslash at the end, `#` inside a word, a misspelt action, three fields, an empty file, two entries for one terminal. Record what it does in the specification.
2. BusyBox inetd: an indented line, quotes, `address:service`, the user field `root.wheel`.
3. Measure the stack of `audit_init_files` with four nested `sh -c`.

## Authored tests

- `src/command.rs`: lines, quotes, redirections, division into commands, word limit, options.
- `src/program.rs`: names, writable places, scripts, devices, assignments. `src/inittab.rs`: actions, fields. `src/inetd.rs`: ports, services, field values, users.
- `src/finding.rs`: capacity 0 and 1, message format. `src/input.rs`: `Debug` output.
- `tests/commands.rs`: console shell in many spellings, logins, scripts, writable places, network services, unclear and quiet commands, nesting limit, servers of inetd.
- `tests/files.rs`: usual file, missing files, purpose, fields, SysV and procd forms, unusual lines, limits at the boundary, services by name, port and address, continuation lines, dropped findings.
- `tests/robustness.rs`: a marker at every position of both files never appears in output; arbitrary bytes and text; a shell behind any chain of wrappers.
- `fuzz/fuzz_targets/init_files.rs`: report and visitor agree.

## Static review

By the author on 2026-12-23, reading only; see `../../../reports/agent-62.md`.

## Static review (independent)

Reviewer: reviewer-61, 2026-12-23. Reading and tracing by hand; nothing was compiled or run. Details:
`../../../reports/reviewer-61.md`.

- Checked: all files for compile errors (MSRV 1.81), panics, limits, redaction, severities, README advice, and the
  expected results of the tests. The reading of `inetd.conf` was compared with the sources of NetBSD, OpenBSD and
  FreeBSD inetd.
- Compile errors found: none. Fixed: spellings that gave no finding or one that was too weak, reading of `on#`, `off#`
  and `internal`, statement about quotes, README advice. Tests were added.
- Open: undocumented behaviour of BusyBox init and inetd; options of interpreters that take a value
  (`python3 -W ignore` looks like a script); programs that start others and are not in the table; an `inittab` without
  entries is Medium for both purposes, a missing one is Info for `Development`.
