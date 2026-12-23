# reviewer-70: systemd-unit-audit

Independent static review, 2026-12-23. Reading only: nothing was compiled, no test was run.
Scope: `crates/embedded-sec-systemd-unit-audit`, `specifications/systemd-unit-audit.md`. Author's report: `reports/agent-69.md`.

## Sources

- Manual pages of systemd at tag `v263`: systemd.syntax, systemd.unit, systemd.service, systemd.exec, systemd.socket,
  systemd.resource-control, systemd.kill (`man/*.xml`, raw.githubusercontent.com, generic client name).
- `NEWS` and `docs/ENVIRONMENT.md` of the same tag, searched for single words.
- **No source file of systemd was opened.** Points marked GK are general knowledge and not confirmed by a source.

## Errors found and corrected

Paths are below `crates/embedded-sec-systemd-unit-audit/`.

1. `src/syntax.rs`, `Reader::physical`: only a newline ended a line. `# a<CR>ExecStart=/bin/sh` was a comment here and is a
   command for systemd (GK); the same behind a NUL byte. Both now end a line, with a finding. A byte order mark in front of a
   later line is removed and reported.
2. `src/audit.rs`, `Entries::next` and `collect`: after `[Service` or `[Service] # x` systemd stops reading the file (GK). The
   crate went on, so `ExecStart=` behind it hid a shell of an earlier file, and later protections were "on". The same after an
   overlong line, which can be the start of a section. Now such text is doubtful: commands count, empty values remove nothing,
   a terminal or socket is not taken away from a shell, every protection is `Unclear`.
3. `src/audit.rs`: systemd ignores a line that is not UTF-8 (GK). A protection on one was "on", and a section name on one
   changed the section, which could hide commands. Now unclear, and the section before is kept.
4. `src/protection.rs`, `Tracker::protections`: `IPCNamespacePath` makes `PrivateIPC` ineffective (manual). Not read before.
5. `src/audit.rs`, `KEYS`: settings that lift protections were silent. New finding `SUA-EXCEPTION` for `PermissionsStartOnly`,
   `RootDirectoryStartOnly` (Low), `ReadWritePaths`, `ExecPaths`, `BindPaths`, `DeviceAllow`, `Delegate`, `DelegateNamespaces`,
   `OpenFile` (Info).
6. `src/audit.rs`, `may_skip_password`: `ImportCredential` with a glob or a new name can bring in `agetty.autologin` or
   `login.noauth`. Now `SUA-UNCLEAR`. Usual getty units give this finding.
7. `src/audit.rs`, `summarize_service`: `SUA-SEVERAL` is no longer reported if the files were not read completely, because a
   doubtful empty value does not remove commands.
8. README, specification, `docs/design.md`: `RestrictNamespaces` has no effect on ARM and RISC-V, and
   `RestrictAddressFamilies` none on some processors (manual), so "on" can mean "no effect"; protections of the file system can
   be undone by a service with enough rights; `JoinsNamespaceOf`; empty drop-in files; a longer list of settings that are not
   known.

Tests were added for 1 to 6 (`src/syntax.rs`, `src/audit.rs`, `tests/files.rs`, `tests/protections.rs`), none for 7. Changed
expectations: `tests/files.rs` (`unusual_lines`), `tests/protections.rs` (`unread_text_makes_every_state_unclear`): one more
`SUA-LINE` for the text behind a NUL byte.

## Checked, no error found

- Compile errors by reading: all source files, tests, example, fuzz target; lengths of all tables.
- Panics, endless loops, text of the files in findings, `Debug` or messages.
- Against the manual: yes and no, continuation lines, masked units, resets of lists, prefixes, `DynamicUser` and what it
  implies, `PrivateDevices`, `CapabilityBoundingSet`, `StandardInput`, templates and the order of drop-in files.
- `command.rs`, `program.rs` and `exec.rs` against `embedded-sec-init-service-audit`: only the intended differences.

## Open

1. All points marked GK. `docs/validation.md` names the checks with `systemd-analyze verify` and `systemctl show`.
2. `runuser`, `setpriv`, `unshare`, `nsenter`, `sudo`, `capsh` and similar are not followed: only `SUA-PROGRAM`, or
   `SUA-UNCLEAR` with the name of a shell in the arguments. **`init-service-audit` has the same gap**; it was not edited.
3. `JoinsNamespaceOf` in `[Unit]`, and `DeviceAllow` together with `DevicePolicy=auto`, are not judged; named in the README.
4. Most settings are unknown to the crate and give no finding; the README names the important ones.

## Confidence

Estimate, not a result: about 90 % that crate and tests compile without a change, about 80 % that all tests pass at once.
