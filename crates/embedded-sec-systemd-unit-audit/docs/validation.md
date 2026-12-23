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
   Also: a single carriage return and a NUL byte behind a comment, a byte order mark in front of a later line, and what is applied after `[Service` and `[Service] # x`, in the unit and in a drop-in file.
4. Commands: `ExecStart=/bin/a ; /bin/b`, a quote in the middle of a word, `!!`.
5. Compare the order of files from `systemctl cat` with the description in the README.
6. Measure the stack of `audit_unit` with nested `sh -c`.
7. Programs that start others, with `echo` as the program: compare `src/wrapper.rs` with the versions in your image. Above all values in the next word (`unshare --mount x`, `prlimit -n x`), `su USER FILE`, `flock FILE -c`, and `capsh ==`.

Record the results in the specification.

## Authored tests

By text search on 2026-12-23: 54 unit tests, 79 integration tests (3 of them property tests), 1 doc test, 1 fuzz target.

- `src/wrapper.rs`: which word is the program for each kind of option, default shells, `su`, `sudo`, `flock`, `capsh` and `ip`, no double entries in the tables.
- `tests/wrappers.rs`: programs that change user, rights, limits or namespaces, in front of an unknown program, a shell, a telnet server and a program in `/tmp`; commands as text, default shells, scripts, unknown options, other directory trees, input of the shell, unchanged severities and protections.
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

By the author on 2026-12-23, reading only; see `../../../reports/agent-69.md`.

## Static review (independent)

By reviewer-70 on 2026-12-23, reading only. Nothing was compiled or run. Details: `../../../reports/reviewer-70.md`.

Checked: all source files, tests, example and fuzz target for compile errors, panics, endless loops and text of the files in the output; the reading rules against the manual pages of systemd 263 (systemd.syntax, unit, service, exec, socket, resource-control); `command.rs`, `program.rs` and `exec.rs` against `embedded-sec-init-service-audit`, without unintended differences.

Corrected, with tests:

- A setting behind a comment and a single carriage return or NUL byte was not seen.
- After a broken section, an overlong line or unusual line ends, an empty value could hide a command, and protections were "on" that systemd may not apply. The same for protections on lines that are not UTF-8, and for a section name that is not UTF-8.
- `IPCNamespacePath` makes `PrivateIPC` ineffective, which was not noticed.
- Settings that lift protections gave no finding: now `SUA-EXCEPTION`.
- `ImportCredential` can bring in the credentials that switch off a login: now `SUA-UNCLEAR`.
- The README did not say that `RestrictNamespaces` has no effect on ARM, and named too few of the settings that are not evaluated.

Open:

- How systemd treats single carriage returns, NUL bytes, later byte order marks, broken sections and lines that are not UTF-8 is general knowledge of the reviewer, not from the manual. The crate reports these cases and is careful. Check them as described above.
- `JoinsNamespaceOf`, and `DeviceAllow` together with `DevicePolicy=auto`, are not judged.

A third open point, programs such as `runuser` and `sudo`, was worked on later, see below.

## Later changes

`src/wrapper.rs` and `tests/wrappers.rs` were written on 2026-12-23 after both reviews, reading only; see `../../../reports/agent-76.md`. The next section is about them.

## Static review of the later changes (independent)

Reviewer: reviewer-76, 2026-12-23. Reading and tracing by hand; nothing was compiled or run. Details:
`../../../reports/reviewer-76.md`.

- Checked: the option tables against the manual pages and the help of BusyBox and toybox, the option reader, its use in
  `src/exec.rs`, compile errors, the expected results of the new tests, and the copy in the sibling package.
- Compile errors found: none. Fixed, with tests: `su USER sh` and `su USER telnetd` gave only Info, although toybox starts
  them directly; `su -- - USER` was read as a script; `switch_root -h` gave nothing; `ip netns %i` gave nothing, and
  `su $X` only Info; the `sudo` options `-a`, `-c`, `-r` and `-t` were missing.
- Open: toybox `su -g GID PROGRAM` takes the program for the user; other names of `setarch` (`i386`, `x86_64`, `uname26`)
  are not in the table; `openvt` may read options behind the program; `sudo -k` alone, `prlimit --nofile` and
  `setsid -d` of toybox are `SUA-UNCLEAR`. No program was run to confirm the manuals.
