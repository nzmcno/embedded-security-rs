# Specification: embedded-sec-systemd-unit-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-69 |

## Problem

In an embedded Linux image with systemd, unit files decide which programs run, as which user, with which
restrictions, and which sockets are open. A debug shell on the serial console, a telnet socket or a drop-in that
switches a restriction off is then on every device. This package reads the text of one service or socket unit with
its drop-in files, supplied by the developer of the image, and returns typed findings with file index and line
number. It is the companion of `init-service-audit`, which does the same for BusyBox init and inetd.

## Non-goals

- Running, starting or contacting anything; reading a file system; finding the unit files of an image.
- Deciding which drop-in files apply and in which order, or whether something starts the unit. Both are inputs.
- Units that are not supplied, generators (`systemd-getty-generator`, `systemd-debug-generator`), the kernel command
  line, system credentials, `system.conf`, units that this one starts (`OnFailure=`, `Wants=`).
- Timers, paths, mounts and other unit types; units of the user manager.
- A score, or a statement that a unit is secure. Missing restrictions are information.
- Checking that a unit is valid. `systemd-analyze verify` does that.
- Any description of how to get access to a device.

## Evidence of gap

Checked 2026-12-23. crates.io API queries: `systemd`, `systemd unit`, `systemd service audit`, `systemd hardening`,
`systemd security`, `systemd lint`, `unit file parser`, `systemd sandbox`, `service hardening`, `systemd-analyze`; one web
search. Negative search results are not proof of absence.

| Crate or tool | Version | License | no_std | What it does | Missing |
|---|---|---|---|---|---|
| [`systemd-unit-edit`](https://crates.io/crates/systemd-unit-edit) | 0.1.5 | Apache-2.0 (crates.io) | not checked | Parser and editor that keeps the text | Judges nothing (description) |
| [`systemd-parser`](https://crates.io/crates/systemd-parser) | 0.1.3 | MPL-2.0 (crates.io) | not checked | nom parser, 2017 | Judges nothing (description); licence needs review here |
| [`freedesktop_entry_parser`](https://crates.io/crates/freedesktop_entry_parser) | 2.0.1 | MPL-2.0 (crates.io) | not checked | Parser | As above |
| [`reforge-systemd-rlimit`](https://crates.io/crates/reforge-systemd-rlimit) | 0.1.0 | LGPL-2.1-or-later (crates.io) | not checked | Reads `Limit...=` values | Everything else |
| [`systemd-lsp`](https://crates.io/crates/systemd-lsp) | 2026.12.3 | MIT (crates.io) | no, language server | Diagnostics for spelling, sections and values (`src/diagnostics.rs` read) | No finding about security was seen there |
| [`systemd-linter`](https://crates.io/crates/systemd-linter) | 0.1.3 | MPL-2.0 (crates.io) | no | Three checks by file name: description, `ExecStart`, `Type` | Security |
| [`pledgeshield`](https://crates.io/crates/pledgeshield) | 0.0.2 | MIT (crates.io) | no | Audits the running PC. `src/harden/systemd.rs` asks `systemctl` and reports root services without `PrivateTmp` and `ProtectSystem`, and commands in `/tmp` | Runs on the audited system; no drop-in logic, sockets or shells were seen in the part read |
| [`systemd-hardening-helper`](https://crates.io/crates/systemd-hardening-helper) | 2026.3.8 | GPL-3.0-only (crates.io) | no | Watches a service with strace and proposes restrictions | Other purpose; source not opened because of its licence |
| [`bashrs`](https://crates.io/crates/bashrs) | 6.66.1 | not checked | not checked | One lint rule (`systemd001.rs`) for unit files; only its heading was read | Not compared further |
| [`systemdlint`](https://github.com/priv-kweihmann/systemdlint) | README of 2026-12-23 | not checked | Python | Linter for cross-compiled images; also names missing restrictions | Python; README names no check for console shells or clear text services |
| `systemd-analyze security` | v263 (manual page) | LGPL-2.1-or-later | host tool | Gives each service an exposure value from 0 to 10 out of its restrictions. `--offline=yes` reads unit files | Needs the systemd program for the host. Rates restrictions only, not what is started or where a socket listens |

Decision: **CREATE**. The parsers were not used as a dependency: reading the format is small, they were not found to be
`no_std`, and two of them have a licence that needs review.

The rules for commands come from `embedded-sec-init-service-audit` in this repository. Its modules are private and the
standards want packages that can be split off, so they were copied and changed. See "Shared rules".

## Sources

All read on 2026-12-23. systemd is LGPL-2.1-or-later: facts were taken from its documentation, no text or code was
copied. **The source code of systemd was not opened.**

| Source | Used for |
|---|---|
| Manual pages of **systemd 263** (`man/*.xml` at tag `v263`, https://github.com/systemd/systemd/tree/v263/man): systemd.syntax(7), systemd.unit(5), systemd.service(5), systemd.socket(5), systemd.exec(5), systemd.resource-control(5) | Syntax, keys, rules for repeated keys |
| systemd-analyze(1), systemd-debug-generator(8), systemd-getty-generator(8) of the same tag | Comparison, limitations |
| `docs/ENVIRONMENT.md` of the same tag | `SYSTEMD_SULOGIN_FORCE` |
| `NEWS` of the same tag (searched, not read) | `PermissionsStartOnly` |
| Unit files `debug-shell`, `getty@`, `serial-getty@`, `emergency` (`units/*.in`, same tag) | To see that usual units give the expected findings. Not copied |
| [systemd.service(5) of version 251](https://www.freedesktop.org/software/systemd/man/251/systemd.service.html) (through a summary) | Prefix `!!`, several commands separated by `;` |
| [agetty(8)](https://man7.org/linux/man-pages/man8/agetty.8.html), [login(1)](https://man7.org/linux/man-pages/man1/login.1.html) (through a summary) | Credentials `agetty.autologin` and `login.noauth` |
| Manual pages of util-linux, sudo, libcap, coreutils, iproute2, runit, daemontools, s6, doas and others; full list in `THIRD_PARTY_NOTICES.md` of the crate | Options of programs that start others |
| Specification of `init-service-audit` | Everything about shells, getty, telnetd, BusyBox and wrappers |

Statements marked *general knowledge* below are not in these pages. They come from the author's knowledge of systemd and
were not checked. The independent review added a few more of this kind.

## Reading rules

| Input | This crate |
|---|---|
| No file | `SUA-NOT-SUPPLIED`, High |
| First file has 0 bytes | The unit is masked (systemd.unit). `SUA-MASKED`, nothing else is evaluated |
| Comment | First character behind blanks is `#` or `;`. Blanks in front are *general knowledge*. Not evaluated |
| Backslash at the end | Joined with the next line that is not a comment; the backslash becomes a blank |
| Two backslashes at the end, a blank behind the backslash, an indented comment between joined lines | Not described. Read as "not joined", "not joined" and "comment", with `SUA-LINE-UNCLEAR` |
| Section | Names count exactly. `X-...` is ignored as systemd does. Any other unknown section, a setting in front of the first section, a judged key in the wrong section or with other letter case: not applied, and a finding says so |
| Unknown key | Ignored without a finding. A misspelt restriction therefore appears as "not set" in `Protections` |
| Yes and no | `1 yes true on` and `0 no false off` (systemd.syntax). Other letter case and `y t n f` are accepted too: *general knowledge*; `systemd-lsp` lists the short forms |
| NUL byte | Not described. Ends the line, `SUA-NUL`, High. Doubtful from here on |
| Carriage return | In front of a newline or the end of the file: removed, `SUA-CR` once per file. Alone: not described; ends the line, `SUA-LINE-UNCLEAR`. Doubtful from here on |
| Byte order mark | At the start of the file: removed. At the start of a later line: removed, `SUA-LINE-UNCLEAR`. Doubtful from here on |
| Broken section, such as `[Service` or `[Service] # x` | `SUA-LINE`; the section before is kept. systemd stops reading there (*general knowledge*). Doubtful from here on |
| Text that is not UTF-8 | `SUA-TEXT`. systemd ignores such lines (*general knowledge*); here a setting on one is evaluated, but doubtful, and a section name is not used |
| Joined line over 2048 bytes; file over 65,536 bytes or 2048 lines; more than 32 files | High, not evaluated |

If a line or file was not evaluated or is doubtful, every state in `Protections` is `Unclear`. A doubtful line can add commands and
addresses, but an empty value on it removes nothing, and it does not take the terminal or socket away from a shell. Behind an
overlong line the text is doubtful too, because that line can be the start of a section.

### Keys that are given several times

"Manual" means that the rule is in the manual pages of version 263.

| Keys | Rule | Basis |
|---|---|---|
| `ExecStart`, `ExecStartPre`, `ExecStartPost`, `ExecCondition`, `ExecReload`, `ExecReloadPost`, `ExecStop`, `ExecStopPost`, `ExecStopPre` | Add up. An empty value removes the earlier lines of the same key | Manual for `ExecStart`; the others have "the same syntax" |
| `ListenStream`, `ListenDatagram`, `ListenSequentialPacket` | Add up. An empty value of any of them removes all addresses | Manual |
| `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction` | Add up. An empty value: not described, `SUA-VALUE`, nothing is removed | Assumption |
| `Environment`, `EnvironmentFile`, `AmbientCapabilities`, `ExecSearchPath` | Add up. An empty value removes the earlier lines | Manual |
| `CapabilityBoundingSet` | Lists are joined, lists with `~` are removed. Empty: no capability at all. `~` alone: all | Manual |
| `SystemCallFilter` | The first line decides between allowing and denying, later ones add or remove. Empty: no filter | Manual |
| `RestrictNamespaces` | As above; also yes and no. Empty: no restriction | Manual |
| `RestrictAddressFamilies` | List, `none`, or `~` list. Empty: no restriction | Manual; that lists add up is an assumption |
| `SystemCallArchitectures` | List. Empty: no restriction | Manual for the default; adding up is an assumption |
| `User`, `DynamicUser`, `NoNewPrivileges`, all `Protect...` and `Private...`, `ProcSubset`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`, `DevicePolicy`, `StandardInput`, `WorkingDirectory`, `Type`, `Accept`, `BindIPv6Only`, `FreeBind`, `SocketMode` | The last value counts | The pages do not say it for each key; it follows from single values. Empty: `User` root, `StandardInput` its default, others "unclear" |
| `StandardInputText`, `StandardInputData`, `NetworkNamespacePath`, `IPCNamespacePath`, `UserNamespacePath` | Only whether the last line has a value | Simplified |
| `RootDirectory`, `RootImage`, `RootMStack` | One line with a value is enough to say that files come from elsewhere | Cautious choice |
| `SetCredential`, `LoadCredential` and their encrypted forms, `ImportCredential` | Every line is looked at. An empty value removes nothing here | Simplified |
| `PermissionsStartOnly`, `RootDirectoryStartOnly`, `ReadWritePaths`, `ExecPaths`, `BindPaths`, `DeviceAllow`, `Delegate`, `DelegateNamespaces`, `OpenFile` | Every line with a value other than no gives `SUA-EXCEPTION` | Simplified. `PermissionsStartOnly` is only in the `NEWS` file: deprecated, still supported |
| `IPAddressAllow`, `IPAddressDeny`, `SocketBindAllow`, `SocketBindDeny`, `RestrictNetworkInterfaces` | Not evaluated. The first line with a value gives `SUA-FILTER` | - |
| `Condition...`, `Assert...` in `[Unit]` | Not evaluated. A line with a value gives `SUA-CONDITION` | - |

Secrets are looked for in every line, also in lines that a later one removes: the text is in the image all the same.

### Order of files

The caller supplies the unit file first and then the drop-in files in the order in which systemd applies them. In short
(systemd.unit): files `*.conf` from all `.d` directories of the unit, its template, its name prefixes and its type,
sorted by file name whatever the directory; for equal names only one counts, `/etc` before `/run` before `/usr/lib`, and
the more specific directory before the more general one.

## Commands

1. Words are divided at blanks. Quotes and C escapes are resolved. An unquoted word `;` starts another command.
2. The prefixes `@ - : + ! |` are read in any order. `!!` is not in the manual of version 263, but in that of 251.
3. The command is then followed as in `init-service-audit`: wrappers, BusyBox, `start-stop-daemon`, `sh -c`, at most four
   levels deep. The programs and rules are in its specification under "Programs that start others". They do not
   change `Protections`: a unit with `User=app` that starts `sudo` still has the user "on".
4. A variable or specifier in the place of a program or script gives `SUA-UNCLEAR`. So does a word that starts with `$`
   among the arguments of getty, login, sulogin, telnetd and `ip`, and of `su`, `chroot` and similar if they
   start a shell because no program is named. `$TERM` is an exception. `%s` as the program is a shell. `%T` and `%V` are places for temporary files, `%t` is `/run`.

What a shell reads from decides about its finding:

| `StandardInput=` | Shell without a script |
|---|---|
| `tty`, `tty-force`, `tty-fail`, `tty-graceful` | `SUA-CONSOLE-SHELL` |
| `socket`, `fd...` | `SUA-NET-SHELL` |
| not set, `null` | `SUA-NO-INPUT`, unless the command text names a terminal below `/dev`, `openvt` or `cttyhack` |
| `file:` | A terminal: `SUA-CONSOLE-SHELL`. `/dev/null`: as without input. Another device or a specifier: `SUA-UNCLEAR`. Another file: `SUA-SCRIPT` |
| `data`, `broker`, unknown | `SUA-UNCLEAR` |

## Shared rules

`src/command.rs`, `src/program.rs` and `src/wrapper.rs` were copied from `init-service-audit` on 2026-12-23, and the checks in `src/exec.rs`
follow its `src/audit.rs`. Tables of shells, services, debug servers, wrappers, quiet programs and interpreters are equal.
A change in one crate has to be made in the other. Intended differences:

| Here | There | Reason |
|---|---|---|
| `/run/user` and the same places below `/var/run` are writable places | not listed | asked for by the task |
| `systemd-sulogin-shell` counts as sulogin | not listed | part of systemd |
| A shell without input is Info | always at the console | systemd connects `/dev/null` by default |
| `inetd` gives Info | quiet | its file is not among the inputs here |
| `$NAME` among the arguments of getty and similar, and of a program that starts a shell by default, is unclear | not looked at | usual in unit files |
| `%` in the name of a program or script is unclear | not looked at | specifiers |
| A variable name below `/tmp` gives `SUA-WRITABLE` too | only unclear | more useful in templates, as in `/tmp/%i` |
| Clear text port in the socket unit, server in the service unit | both in one line, reported once | two units, audited one by one |

## Findings and severities

The list is in the package README. Severities are this crate's own judgement.

- Access at the console is High in a release image and Info in a development image, as in the sibling crate.
- `Activation::NotStarted` limits findings about what the unit does to Low: the unit stays in the image, and the kernel
  command line (`systemd.wants=`, `systemd.debug_shell`) or root can start it. Unread text and secrets keep their severity.
- `Activation::Unknown` is judged like `Started`.
- A restriction that is switched on and later switched off is Medium, one that is changed to something that may allow more
  is Low, one that was never on is Info.
- A listening address is Low or Info. A port of a clear text service has the severity of that service, also on loopback.
- A service that is started as root is Info, also if its command changes the user, with `StandardInput=socket` Medium as for inetd.

## Public API (sketch)

```rust
pub struct Unit<'a> { pub kind: UnitKind, pub files: &'a [&'a [u8]], pub activation: Activation }
pub fn audit_unit<const N: usize>(&Unit, ImagePurpose) -> Report<N>;
pub fn visit_findings(&Unit, ImagePurpose, impl FnMut(Finding)) -> Protections;
pub struct Finding { severity, kind: FindingKind, file: Option<usize>, line: Option<u32> }
impl Protections { pub fn state(&self, Protection) -> ProtectionState; }
```

## Invariants

- No panic on any input. Two walks over the text; loops bounded by its length, nesting by a constant.
- No public type holds or prints text of the files. `Debug` of `Unit` shows the number of files and bytes.
- Dropped findings are counted and count for the highest severity.

## Resource limits

See the README. No heap.

## Error model

The audit cannot fail. What cannot be read is a finding.

## Dependencies / features

None at run time. `alloc` and `std` are reserved. Dev: `proptest`. Fuzz: `libfuzzer-sys`.

## Licensing rationale

Independent implementation from documentation. Copied code comes from this repository only.

## Threat model

- Hostile file: bounded work, checked access.
- Passwords and names in unit files: findings carry a kind, a file index and a line.
- Spellings that avoid a finding: quotes, escapes, continuation lines, prefixes, `@` with another `argv[0]`, wrappers,
  resets that do not reset, letter case. A renamed program gives `SUA-PROGRAM`.

## Acceptance cases

1. A shell on a terminal is found through prefixes, quotes, escapes, continuation lines and wrappers.
2. A drop-in that resets `ExecStart=` removes the finding; one that only adds a line does not.
3. A restriction that a drop-in switches off is reported at the line of the drop-in.
4. No marker word in the text occurs in any output.
5. Limits at the boundary: 2048 and 2049 lines, 65,536 and 65,537 bytes, 2048 and 2049 bytes per line, 32 and 33 files.

## Validation status

NOT_RUN.
