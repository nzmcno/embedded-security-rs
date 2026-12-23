# Specification: embedded-sec-crontab-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |

## Problem

cron starts commands as root, without anybody watching. A line that runs a script from `/tmp`, or from a stick that
somebody plugs in, hands root to other users. A line with a small mistake in its form does not run at all, and with some
cron programs neither do the other lines of the file. Owners of a device or of a firmware image should find such lines
before delivery.

## Non-goals

- To run or schedule anything, to open files, to look at owners and rights of files.
- To judge the content of scripts, of `cron.daily` and similar directories, or of `at` jobs.
- To be a complete shell. What is not followed gives a finding.
- To say how a weak line is misused.

## Evidence of gap

This repository, 2026-12-23, `git grep -il cron`: no crate judges crontabs. `embedded-sec-init-service-audit` and
`embedded-sec-systemd-unit-audit` judge what starts at boot, `embedded-sec-sudoers-audit` who may become root.

crates.io, 2026-12-23, search API. Queries: `cronparse`, `crontab`, `cron-ledger`, `unbidden`, `sootmark-persistence`,
`cronp`, `cron-parser`, `cron audit`, `crontab lint`, `cron security`, `crontab parser`, `anacron`, `cron.d`, `cronie`,
`cron linter`, `cron privilege`, `persistence audit`, `linux hardening audit`, `shell wildcard lint`,
`crontab permission`, `cron job security scanner`, `firmware cron`, `busybox crond`, `openwrt audit`,
`root cron writable`. A negative search is no proof of absence.

| Crate | Version | What it does | What is missing here | License |
|---|---|---|---|---|
| [chkcrontab](https://crates.io/crates/chkcrontab) | 1.2.3 | closest: checks form, users and names in `cron.d` | program with `std`, no library; prints lines; does not judge commands, places, downloads or secrets | MIT OR Apache-2.0 |
| [sootmark-persistence](https://crates.io/crates/sootmark-persistence) | 0.4.1 | reads crontabs of a host, marks temporary directories and downloads | `std`; returns the text; no `PATH`, wildcards, times or differences between cron programs | MIT OR Apache-2.0 |
| [unbidden](https://crates.io/crates/unbidden) | 0.3.4 | inventory of what starts by itself, also BusyBox crond | `std`, needs a file system; returns commands, gives no severity | MIT |
| [cron-ledger](https://crates.io/crates/cron-ledger) | 1.0.0 | compares times with the log | does not judge commands | MIT OR Apache-2.0 |
| [crontab-rs](https://crates.io/crates/crontab-rs) | 0.2.0 | a cron daemon | does not judge | MIT OR Apache-2.0 |
| [cronparse](https://crates.io/crates/cronparse), [cronp](https://crates.io/crates/cronp) (`no_std`), [cron-parser](https://crates.io/crates/cron-parser), croner, cronexpr | 0.5.1, 0.3.0, 0.13.0, 5.1.2, 2.0.0 | parsers for times | no judgement | permissive |
| [pledgeshield](https://crates.io/crates/pledgeshield), [clinic](https://crates.io/crates/clinic) | 0.0.2, 1.0.1 | look at the running host | `std`, by manifest and description only | MIT |
| [crontab](https://crates.io/crates/crontab), [systemd-crontab-generator](https://crates.io/crates/systemd-crontab-generator) | 0.2.0, 1.0.2 | parser; generator | source not read | BSD-4-Clause; MIT |
| reforge-cron-command and other `reforge-*` crates, bulwark-core | | | not opened because of their license | GPL, LGPL, AGPL |

Gap: no library for `no_std` judges the text of crontabs, for a named cron program, without returning the text.

## Sources of facts

All read on 2026-12-23. Nothing was copied.

| Source | Used for |
|---|---|
| crontab(5), cron(8), crontab(1) of Debian 13 (cron 3.0pl1-197), https://manpages.debian.org/trixie/cron/crontab.5.en.html | form, `cron.d`, owner and rights |
| cron 3.0pl1-197 of Debian, `entry.c`, `env.c`, `user.c`, `do_command.c` in part, and patches to them (Paul Vixie's license). `database.c` is partly under the GPL and was not opened | what an unreadable line does, lengths, ranges, steps |
| crontab(5), cron(8), crontab(1), anacrontab(5) of cronie, https://man7.org/linux/man-pages/man5/crontab.5.html | the same for cronie |
| cronie commit `e082df2a1bf06baae8100fc641da14a4403b4a40`, `entry.c`, `env.c`, `misc.c`, parts of `database.c`, `user.c`, `do_command.c` (ISC). The part for anacron is under the GPL and was not opened | names skipped in `cron.d`, rights, `-` in front, mail addresses |
| run-parts(8), anacrontab(5) of Debian | names, form |
| crontab(1), crond(8) of dcron as text. Source is under the GPL and was not opened | dcron |
| https://www.busybox.net/downloads/BusyBox.html, help text only | options of BusyBox crond |
| comments in `unbidden` 0.3.4, `src/collect/cron.rs` (MIT) | how BusyBox crond reads a file. **Second hand, not verified** |
| POSIX, https://pubs.opengroup.org/onlinepubs/9799919799/utilities/crontab.html | fields, `%`, `cron.allow` |

The OpenWrt wiki asks for a check against automatic access and was not read.

## Public API (sketch)

```rust
pub enum CronProgram { Debian, Cronie, BusyBox, Dcron, Unknown }
pub enum FileKind { System, Directory, User, Anacrontab, Allow, Deny }
File::new(kind: FileKind, name: &str, text: &[u8]) -> File
audit_crontabs::<N>(files: &[File], program: CronProgram) -> Findings<N>
```

`name` is the file name. It counts for `Directory` (some names are skipped) and `User` (it is the account; without a name
root is assumed).

## Input/output formats

### Lines

| Point | Debian | cronie | BusyBox | dcron | Unknown |
|---|---|---|---|---|---|
| `/etc/crontab` | read | read | not read | not read (not in its manual) | read |
| `/etc/cron.d` | names of letters, digits, `_`, `-` | all but `.x`, `#x`, `x~`, `.rpmsave`, `.rpmorig`, `.rpmnew` | not read | read, no user column in its manual | as the strictest and the most open |
| unreadable line | whole file ignored | line ignored | line ignored | line ignored (assumed) | as Debian |
| missing line end at the end | whole file ignored | line ignored | no effect | assumed as cronie | as Debian |
| `%` | ends the command | ends the command | ordinary | ordinary (not documented) | whole text judged, with finding |
| settings | any, not `CRON_TZ` | any | `MAILTO=`, `SHELL=`, `PATH=` without blanks | none | any |
| `\` at the end | ordinary | ordinary | joins lines | ordinary | ordinary |
| backwards range | no error, never fits | error | error (assumed) | goes over midnight | error |

- A setting is `NAME = value`, both may be in quotes. Its value is taken as it stands; variables and `~` are not
  replaced. It holds for the lines behind it.
- `#` starts a comment only as the first character of a line. Behind a command it is part of the command, and the shell
  takes it for a comment.
- Names of days and months have exactly three letters. A step needs `*` or a range, and must not be 0.
- If day of month and day of week both do not begin with `*`, one of them is enough. Otherwise both must fit.

### Commands

The command is read like a POSIX shell does, as far as described here:

- quotes, backslashes, `;`, `&`, `&&`, `|`, `||`, line ends, groups, redirections; the text in `$( )`, backquotes and
  `<( )` as commands of their own; words such as `if` and `then` in front of a command.
- assignments in front of a program, and `env`, `nice`, `ionice`, `flock`, `timeout`, `sudo`, `su -c` and others from a
  table with their options. An option that is not in the table gives `CTB-UNCLEAR`.
- `sh -c 'text'`, `su -c`, `flock -c`, `trap` as text with commands; `cd`; `find -exec`; `xargs`; `run-parts`.

"Writable place": `/tmp`, `/var/tmp`, `/usr/tmp`, `/home`, `/media`, `/dev/shm`, `/dev/mqueue`, `/run/user`,
`/run/lock`, `/run/media`, `/run/shm`, `/var/lock`, `/var/run/{user,lock,media,shm}`, the list of
`embedded-sec-sudoers-audit`. Added: below `/mnt`, names that begin with `usb`, `sd`, `mmcblk` or `removable`, since small
systems mount sticks and cards there. For a job of another account than root, its own directory in `/home` does not count.

### Findings

Codes begin with `CTB-`; no other crate uses this prefix (search on 2026-12-23). The README has the table with
severities. Principles:

- High: other users can decide what root runs; or something was not judged; or a whole file is ignored.
- One step lower for a job of an account that is not root.
- Medium: root depends on a server, on names of files or on something this crate cannot follow; a line does not do what
  it seems to say.
- Info: once per file, with a count.

## Invariants

- No text of the input in results, `Debug` or `Display`. Names in findings come from tables of the crate.
- An unknown cron program is judged like the worst one.
- What is not followed gives a finding.
- A usual crontab of a distribution gives neither High nor Medium.
- Same input, same findings in the same order.

## Resource limits

| Limit | Value | Behind it |
|---|---|---|
| Line | 1024 bytes | `CTB-LINE-LONG`, High. Debian allows 998 characters for a command |
| Lines per file | 20,000 | `CTB-LIMIT`, High |
| Buffer for a line, its words and nested texts | 3072 bytes | `CTB-UNCLEAR` |
| Words per command, redirections, `$( )` per command | 48, 6, 6 | `CTB-UNCLEAR` |
| Nested texts at a time, commands per line | 8, 128 | `CTB-UNCLEAR` |
| Names in `cron.allow` and `cron.deny` that are compared | 256 each | `CTB-LIMIT`, Low |

No recursion, no heap. Time grows with the length of the text; per line it is bounded by the limits.

## Error model

No errors. Unreadable text is a finding.

## Dependencies / features

No runtime dependencies. `alloc` and `std` are reserved. `proptest` for tests, `libfuzzer-sys` for fuzzing.

## Licensing rationale

MIT OR Apache-2.0, own work. Facts come from manuals and permissively licensed source. Cron programs under the GPL were
not opened, only a short start script of Buildroot, from which nothing was taken (`THIRD_PARTY_NOTICES.md`).

## Threat model

The text can be hostile: it may try to cause a panic, long run time, silence, or its own text in a report. An attacker who
can already write a crontab of root has root; the crate finds careless lines and does not detect intruders reliably.

## Synthetic examples

```text
PATH=/usr/bin:/bin
*/5 * * * * root /tmp/check.sh
```

gives `CTB-PROGRAM-WRITABLE`, High, line 2.

## Acceptance cases

1. Synthetic files in the form of Debian, cronie, anacron and OpenWrt give no High and no Medium.
2. A program or script in `/tmp` is found directly, behind each wrapper of the table, in `sh -c`, in `$( )`, behind `cd`,
   `if … then`, `find -exec`, `.`, and as `< file` of a shell.
3. A download into a shell is found with `|`, `$( )`, `<( )`, and with a file in between.
4. The same line gives different results for the cron programs as in the table above.
5. Every code occurs in an expected result.
6. No run of eight characters of a name, path, host or secret occurs in any output, also for cut and damaged texts.
7. Arbitrary bytes give no panic.

## Validation status

NOT_RUN.
