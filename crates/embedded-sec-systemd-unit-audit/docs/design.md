# Design

## Problem

Find access without a login, clear text services, open sockets and cancelled protections in systemd units of one's own embedded Linux image. Specification with sources and reading rules: `../../../specifications/systemd-unit-audit.md`.

## Structure

| Module | Role |
|---|---|
| `input` | Unit, purpose, activation, size limits |
| `finding` | Findings, severities, report |
| `syntax` | Lines, sections, settings, words by the rules of systemd. Private, without `Debug` |
| `command` | Commands and words of the shell, options |
| `program` | Programs by name, places by path |
| `wrapper` | Programs that start others: their options, and which word is the program |
| `exec` | Prefixes, and the check of one command |
| `listen` | Addresses of sockets |
| `protection` | State of the protections |
| `secret` | Text that looks like a secret |
| `audit` | Entry points, table of settings, the two rounds |

## Kept in step with `embedded-sec-init-service-audit`

Both packages judge commands. The other package keeps its modules private, and packages have to be separable, so there is a copy and no dependency. **A change to one of these has to be made in both packages:**

| Here | There |
|---|---|
| `src/command.rs`: `next_command`, `split_words`, `Options` | `src/command.rs`, there also with the grammar of `inetd.conf` |
| `src/program.rs`: all tables, `Program::of`, `mentions`, `is_script`, `is_assignment` | `src/program.rs` |
| `src/wrapper.rs`: all, except the mark for programs that open a terminal (`cttyhack`, `openvt`) | `src/wrapper.rs` |
| `src/exec.rs`: from `check_text` to the end | `src/audit.rs` |
| `src/exec.rs`: `check_name` | `src/inetd.rs`: `check_server` |
| `src/listen.rs`: `Port::of` | `src/inetd.rs`: `Named::of` |
| `ClearTextService` with its severities | `src/finding.rs` |

`tests/agreement.rs` holds the names and expected results that must be equal, and `tests/wrappers.rs` has the same cases in both packages. Nothing compares the two packages automatically. Intended differences are listed in the specification under "Shared rules".

## Decisions

- **No text in findings.** Not even the name of a setting that the crate does not know: in a damaged line a password can stand in its place.
- **Order of the files and activation are inputs.** The text does not contain them. Guessing would give wrong results silently.
- **Two rounds.** `StandardInput` can stand behind `ExecStart` or in a later file, and an empty value removes earlier lines. The first round collects this, the second one judges what is left. No list of lines has to be stored: a counter through all lines marks where a list was emptied.
- **What a shell reads from decides.** systemd connects `/dev/null` by default, so `ExecStart=/bin/sh` alone gives no access. A shell on a terminal or socket does.
- **An unknown option of a program that starts another one makes the command unclear.** The word behind it can be its value or the program. `env -S`, `sudo -e` and `openvt -u` are left out of the tables on purpose. `firejail`, `systemd-run`, `run0`, `sg` and `newgrp` are always unclear: they have many options and profiles, work through the service manager, or need rules of their own.
- **Another user, fewer rights or a namespace in the command do not change a severity**, and do not change `Protections`, which are about the unit. The files do not say what the other user may do. Only a different set of files matters: `inetd` and quiet programs then read files that are not in this image. `unshare --mount` alone is none, because the new namespace starts with the same mounts.
- **Missing protections are information.** Many services need no more, and `systemd-analyze security` rates them better. A protection that someone switched on and someone else switched off is a sign of a mistake or a forgotten test, so it is Medium.
- **Lists of one file belong together.** Several lines of `SystemCallFilter` in one file are normal. Only an addition in a later file is reported as widened.
- **Unread text makes every state unclear.** The line could have switched anything off.
- **A doubtful line can add, but not remove.** Where the manual does not say how systemd divides the text, or systemd may stop reading, the rest of the file is evaluated, but it does not hide what earlier lines do. NUL bytes and single carriage returns end a line, so that a comment cannot hide a setting.
- **Secrets are looked for in removed lines too.** They are in the image all the same.
- **Unknown settings are ignored silently.** There are hundreds, and `systemd-analyze verify` reports them. Known ones in the wrong section or letter case are reported, because someone relies on them. Settings that lift protections are the exception: a few important ones give `SUA-EXCEPTION`, the README names others.
- **An address does not lower the severity of a clear text port.** Other programs on the device and forwarded ports reach loopback too.

## Invariants

- No panic on any input: no indexing, no unchecked arithmetic on lengths from input.
- `split_unit_words` moves forward on every call, and what it writes never overtakes what it reads.
- Both rounds count lines in the same way.
- `len + dropped` is the number of findings.
- `ImagePurpose` and `Activation::NotStarted` change severities, never which findings there are.

## Error model

There are no errors. What cannot be read is a finding.

## Threat model

- Hostile file: bounded work, checked access, fuzz target.
- Leak through reports or logs: excluded by the types, tested with a marker at every position.
- Someone who writes the files so that a finding does not appear: see "Threat model" in the specification.
- Out of scope: process memory, wrong order of files, and the caller's handling of the input.

## Open questions

- Behaviour that the manual does not describe. Tests with `systemd-analyze verify` and `systemctl show` could answer it without reading the source (`validation.md`).
- Severities, lists of names and the list of writable places are judgement.
- A shared package for the rules about commands would remove the copy. That is a decision for the repository, not for this package.
