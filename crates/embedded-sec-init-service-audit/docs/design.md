# Design

## Problem

Find access without a login, and services in clear text, in the `inittab` and `inetd.conf` of one's own embedded Linux image. Specification with sources and reading rules: `../../../specifications/init-service-audit.md`.

## Structure

| Module | Role |
|---|---|
| `input` | Files, purpose, size limits |
| `finding` | Findings, severities, report |
| `command` | Lines, commands, words, options. Private, without `Debug` |
| `program` | Programs by name, places by path |
| `wrapper` | Programs that start others: their options, and which word is the program |
| `audit` | Entry points, and the check of one command |
| `inittab`, `inetd` | Fields of the two files |

## Decisions

- **No text in findings.** Not even the name of the program: in a damaged line a password can stand in its place. The line number leads the owner to the entry.
- **The caller states the purpose.** A shell at the console is wanted during development. The files do not say which image it is. Only findings about the console depend on it.
- **`askfirst` is as serious as `respawn`.** Enter is not a password.
- **What a command starts decides, not its first word.** Wrappers are followed with a table of their options (`src/wrapper.rs`). A wrapper that is not in it gives `ISA-UNCLEAR` if a shell or listed service is among its arguments, otherwise `ISA-PROGRAM`.
- **An unknown option of a wrapper makes the command unclear.** The word behind it can be its value or the program. Three known options are left out of the tables on purpose, because following them would need more rules: `env -S`, `sudo -e`, `openvt -u`.
- **Another user, fewer rights or a namespace do not change a severity.** The files do not say what the other user may do, and a namespace is no login. Root findings only speak of the start. Only a different set of files matters: `inetd` and quiet programs then read files that are not in this image.
- **`unshare --mount` alone is no other set of files**: the new namespace starts with the same mounts. `ip netns exec` is one, because a network namespace can have its own files for `/etc`.
- **Some launchers are always unclear**: `firejail` has about 150 options and its own profiles, `systemd-run` and `run0` work through the service manager, `newgrp` and `sg` need rules of their own and are rare in start-up files.
- **Scripts and unknown programs are always named as such.** Otherwise a clean report would hide that `rcS` starts everything else.
- **A quiet list** keeps `mount`, `reboot` and similar from filling the report. Behind a network port, `chroot` or similar the same programs give `ISA-PROGRAM`. Programs that run commands from their own configuration are not on the list.
- **Words are resolved in place** in one buffer of a line. The text gets shorter, never longer.
- **The SysV form is recognised by actions that only it has.** A SysV file without `initdefault` and the like cannot be told apart and is judged as BusyBox. `ISA-RUNLEVELS` is then the hint.
- **Lines that may be joined are evaluated separately** in `inittab`, because joining is not documented. In `inetd.conf`, indented lines are joined as in the BSD programs, and evaluated alone if they look like an entry.
- **`argv[0]` in `inetd.conf`** decides for BusyBox and `tcpd`. For other programs it is only a name, and the path counts. If it names a shell or listed service and the path does not, `ISA-UNCLEAR` is added, because the path can be a link to BusyBox.
- **A line that names `nc`, `socat` or `/dev/tcp/`** is judged as if all its commands were on the network. Pipes and named files between them are not followed.
- **Listen addresses do not lower a severity.** Forwarded ports and other programs on the device reach loopback too.

## Invariants

- No panic on any input: no indexing, no unchecked arithmetic on lengths from input.
- Every round of the loop over the words of a command returns or moves forward. Nesting is limited to 4 levels.
- `len + dropped` is the number of findings.
- `ImagePurpose` changes severities, never which findings there are.

## Error model

There are no errors. What cannot be read is a finding.

## Threat model

- Hostile file: bounded work, checked access, fuzz target.
- Leak through reports or logs: excluded by the types, tested with a marker at every position.
- Someone who writes the files so that a finding does not appear: see "Threat model" in the specification.
- Out of scope: process memory, and the caller's handling of the input.

## Open questions

- Behaviour of BusyBox init and inetd that is not documented. Tests on a running system could answer it without reading the source (`validation.md`).
- Severities, the list of programs and the list of writable places are judgement.
- Brace expansion (`{sh,-i}`) and `case` patterns are not understood; they give `ISA-UNCLEAR` or `ISA-PROGRAM`. Commands inside `case` are found.
