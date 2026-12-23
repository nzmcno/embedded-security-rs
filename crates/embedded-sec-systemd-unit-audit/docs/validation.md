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
cargo run --example audit_unit
cd fuzz && cargo +nightly fuzz run units -- -max_total_time=300
```

## Checks against running software

No hardware is needed. In a disposable virtual machine with systemd 263 and synthetic units, with `systemd-analyze verify` and `systemctl show`:

1. Lines: a blank behind a backslash, two backslashes at the end, an indented comment between joined lines, a line that is not UTF-8, blanks in front of a setting.
2. Values: `Yes`, `y`, an empty value for `NoNewPrivileges`, `ListenFIFO=` after `ListenStream=80`, several lines of `RestrictAddressFamilies` and `SystemCallArchitectures`.
3. `DynamicUser=yes` together with `ProtectSystem=no`.
4. Commands: `ExecStart=/bin/a ; /bin/b`, a quote in the middle of a word, `!!`.
5. Compare the order of files from `systemctl cat` with the description in the README.
6. Measure the stack of `audit_unit` with nested `sh -c`.

Record the results in the specification.

## Authored tests

- `src/syntax.rs`: lines, comments, continuation, unusual bytes, limits, statements, yes and no, quotes, escapes, several commands. `src/command.rs`: words and commands of the shell, word limit, options.
- `src/program.rs`: names, writable places, scripts, devices, assignments. `src/listen.rs`: addresses, paths. `src/secret.rs`: names and values. `src/audit.rs`: settings by type of unit, modes, inputs, search paths.
- `src/protection.rs`: values, lists, users, implied protections. `src/finding.rs`: capacity 0 and 1, message format. `src/input.rs`: `Debug` output.
- `tests/agreement.rs`: names and results that must be equal to those of `embedded-sec-init-service-audit`.
- `tests/commands.rs`: input, prefixes, quotes, nesting, variables, logins, writable places, number of commands, purpose and activation, secrets.
- `tests/sockets.rs`: addresses, versions of IP, modes, resets, started service.
- `tests/protections.rs`: every protection on and cancelled, order of files, lists, unread text.
- `tests/files.rs`: drop-in files, sections, settings that are not applied, unusual lines, masked unit, limits at the boundary.
- `tests/robustness.rs`: a marker at every position never appears in output; arbitrary bytes and text; a shell behind any chain of wrappers.
- `fuzz/fuzz_targets/units.rs`: report and visitor agree.

## Static review

By the author on 2026-12-23, reading only; see `../../../reports/agent-69.md`. An independent review is still needed.
