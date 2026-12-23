# Specification: embedded-sec-init-service-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (by the author) |
| Validation | NOT_RUN |
| Owner | agent-62 |

## Problem

Small embedded Linux images often use BusyBox init. Its file `/etc/inittab` decides what runs on the serial
console, and `/etc/inetd.conf` which services answer on the network. A shell without a login, or a telnet
service from the development phase, that is left there is then on every device. This package reads the text of
the two files, supplied by the developer of the image, and returns typed findings with file and line number.
It is the companion of `account-file-audit`, which checks the accounts behind a login.

## Non-goals

- Running, starting or contacting anything; reading a file system.
- What a script does. Every script that is started is named as "not seen" by a finding.
- systemd, procd, runit, OpenRC, s6, scripts under `init.d`, `rc.local`, xinetd, `inetd.d`, cron, kernel
  command line (`init=`), U-Boot.
- Judging the SysV form of inittab. It is recognised and reported.
- Settings of SSH, HTTP and other services; port numbers of programs started directly; firewalls.
- A complete shell parser. What is not understood gives `ISA-UNCLEAR`.
- Any description of how to get access to a device.

## Evidence of gap

Checked 2026-12-23. crates.io API queries: `unbidden`, `sootmark`, `yinetd`, `inetd`, `inittab`, `busybox init`,
`firmware audit`, `init system parser`, `telnetd`, `persistence audit`, `etc inetd.conf`, `getty`,
`embedded linux audit`, `firmware rootfs`. Negative search results are not proof of absence.

| Crate | Version | License | no_std | What it does | Missing |
|---|---|---|---|---|---|
| [`unbidden`](https://crates.io/crates/unbidden) | 0.3.4 | MIT (`LICENSE`, `Cargo.toml` read) | no | Lists everything that starts by itself on a Linux system, among it `inittab` in the SysV and the BusyBox form and `inetd.conf` (`src/collect/inittab.rs`, `inetd.rs` read at commit f40f591) | Needs `std`, a directory tree with `/sbin/init`, SQLite, tree-sitter and D-Bus crates, Rust 1.85. An inventory: entries hold the command text. No finding for a console shell without login, automatic login or clear text services was seen in the two files |
| [`sootmark-persistence`](https://crates.io/crates/sootmark-persistence) | 0.4.1 | MIT OR Apache-2.0 (manifest) | no | Reads places where intruders keep access: cron, systemd, SSH and others | Neither file is among its kinds (crate documentation and file list read) |
| [`yinetd`](https://crates.io/crates/yinetd) | 0.0.0 | MIT OR Apache-2.0 (crates.io) | no | Nothing: `main` prints "Hello, world!" | Everything |
| [`fat-toolkit-analyze`](https://crates.io/crates/fat-toolkit-analyze) | 2.1.0 | FSL-1.1-ALv2 (crates.io) | not checked | Firmware analysers | Licence is not on the permitted list; source not read |
| [`android-doctor`](https://crates.io/crates/android-doctor) | 0.5.1 | not checked | not checked | Android images | Judged by its description only |
| `embedded-sec-account-file-audit` | this repo | MIT OR Apache-2.0 | yes | Accounts and passwords | Does not know which program asks for them |
| `embedded-sec-config-audit`, `embedded-sec-boot-log-posture`, `embedded-sec-wireguard-config-audit` | this repo | MIT OR Apache-2.0 | yes | Build options, ESP32 boot messages, WireGuard | Other inputs. Their style of findings was followed |

Decision: **CREATE**. No sibling crate is a dependency; `FileInput`, `Severity` and `Report` are small and repeated.

## Sources

All read on 2026-12-23.

| Source | Used for |
|---|---|
| BusyBox `examples/inittab`, last changed 2019-11-17 (commit 419d0294e9e9), **comments only**; read in the GitHub mirror `mirror/busybox`, because `git.busybox.net` answered 404. Newest release on busybox.net: 1.38.0 of 13 May 2026 | Fields, list of actions, built-in defaults, meaning of `-` |
| [BusyBox command help](https://www.busybox.net/downloads/BusyBox.html); the page names no version | Options of getty, login, telnetd, ftpd, tftpd, inetd, nc, tcpsvd, udpsvd, su, start-stop-daemon and of the wrappers |
| [Buildroot manual](https://buildroot.org/downloads/manual/manual.html), chapter on init systems | BusyBox and SysV forms differ |
| [`inittab(5)`](https://manpages.debian.org/bookworm/sysvinit-core/inittab.5.en.html), Debian bookworm | SysV form, prefixes `+` and `@` |
| [`agetty(8)`](https://man7.org/linux/man-pages/man8/agetty.8.html), [`sulogin(8)`](https://man7.org/linux/man-pages/man8/sulogin.8.html), [`mingetty(8)`](https://manpages.debian.org/bookworm/mingetty/mingetty.8.en.html) | Automatic login, login program, `sulogin --force` |
| [`telnetd(8)`](https://manpages.debian.org/bookworm/inetutils-telnetd/telnetd.8.en.html) of GNU inetutils, [`telnetd(8)`](https://linux.die.net/man/8/telnetd) of netkit | `-E`, `-L` |
| [NetBSD](https://man.netbsd.org/inetd.8) (12 October 2021), [OpenBSD](https://man.openbsd.org/inetd.8) (10 February 2020), [FreeBSD 14.3](https://man.freebsd.org/cgi/man.cgi?query=inetd&sektion=8) (29 September 2022) `inetd(8)`; [GNU inetutils manual](https://www.gnu.org/software/inetutils/manual/inetutils.html) | Fields, addresses, IPv6, built-in services |
| Source code under BSD licences: NetBSD `usr.sbin/inetd/parse.c` 1.6; OpenBSD `usr.sbin/inetd/inetd.c` 1.165; FreeBSD `usr.sbin/inetd/inetd.c`, functions `skip` and `nextline` | Continuation lines, quotes (NetBSD: anywhere in a word; FreeBSD: only at its start; OpenBSD: none), comments, line length |
| `unbidden` 0.3.4 (MIT) | What it says about BusyBox init; marked below |
| Manual pages of util-linux, sudo, libcap, coreutils, iproute2, runit, daemontools, s6, doas and others; full list in `THIRD_PARTY_NOTICES.md` of the crate | Options of programs that start others |
| [ETSI EN 303 645 V3.1.3](https://www.etsi.org/deliver/etsi_en/303600_303699/303645/03.01.03_60/en_303645v030103p.pdf), provisions 5.5-1, 5.5-5, 5.6-1, 5.6-4A, 5.6-5, 5.6-7 | Requirements named in the README |

**The BusyBox source code (GPL-2.0) was not opened.** The same holds for procd (OpenWrt), sysvinit and GNU
inetutils. The OpenWrt documentation could not be read, because the site asks for a bot check; the procd actions
`askconsole`, `askconsolelate` and `respawnlate` come from a summary of a web search and are not confirmed.

## What is known about BusyBox init, and how

| Statement | Basis |
|---|---|
| `<id>:<runlevels>:<action>:<process>`; the id is a terminal below `/dev`, empty for the console; runlevels are ignored | documentation |
| Actions `sysinit`, `wait`, `once`, `respawn`, `askfirst`, `shutdown`, `restart`, `ctrlaltdel`; for others init prints an error and goes on | documentation |
| `askfirst` waits for Enter. No password is mentioned | documentation |
| No inittab: built-in defaults with `askfirst` shells on the console and on tty2 to tty4 | documentation. Other versions of the file name other terminals |
| An inittab without entries | **not documented** (`ISA-NO-ENTRIES`) |
| Letter case and blanks in the action; two entries for one terminal | **not documented**. A deviating spelling is `ISA-ACTION-UNKNOWN`, and its command is evaluated. All entries are evaluated |
| A backslash at the end joins two lines; `#` ends the line anywhere; fewer than four fields are skipped | `unbidden` says so. Not verified. `ISA-CONTINUED`, `ISA-HASH`, `ISA-FIELDS` |
| A command with shell characters is given to `/bin/sh -c` | `unbidden` says so; `inittab(5)` says it for SysV |

How BusyBox inetd reads its file is not documented apart from two example lines in the command help.

## Reading rules

| Input | This crate |
|---|---|
| Comment | inittab: first character that is not a blank is `#`. inetd.conf: first character is `#`; behind a blank the BSD programs do not see a comment. Comments are not evaluated |
| Indented line in inetd.conf | Continues the entry before (three BSD sources). Joined and evaluated, and also evaluated alone if it looks like an entry. `ISA-CONTINUED` |
| Backslash at the end of a line | `ISA-CONTINUED`; both lines are evaluated separately |
| NUL byte | `ISA-NUL` (High), evaluated up to it |
| Carriage return | Removed, `ISA-CR` once per file |
| Line or joined entry over 1024 bytes | `ISA-LONG-LINE` (High), not evaluated. The OpenBSD buffer has 1024 bytes |
| Over 65,536 bytes or 512 lines | `ISA-TOO-LARGE` (High), not evaluated |
| SysV form | An action that only SysV knows. `ISA-SYSV` once; id, runlevels and actions are not judged, commands are |
| `address:` alone in inetd.conf | `ISA-ADDRESS-LINE` |
| `.include`, `service on …` (NetBSD) | `ISA-DIRECTIVE`, `ISA-KEY-VALUE`; not evaluated, except the name of a service that is on |

A listen address never lowers a severity.

## Commands

1. The text is divided at `;`, `&`, `|`, parentheses, backquotes and line ends outside quotes.
2. Redirections and assignments are removed, quotes and backslashes resolved.
3. The name behind the last `/` is looked up. Wrappers, `exec`, `busybox`, shell keywords and
   `start-stop-daemon` are followed to the program that they start; `sh -c`, `su -c`, `flock FILE -c` and `eval` to
   their text, at most four levels deep. See "Programs that start others".
4. A program or script from a variable or pattern, an unclosed quote, `$'...'`, a substitution inside double quotes,
   more than 48 words and too much nesting give `ISA-UNCLEAR`.
5. An unknown program gives `ISA-PROGRAM` (Info). If one of its arguments is the name of a shell or of a listed
   service, it gives `ISA-UNCLEAR` (Medium) instead.

So every command that is started ends in a finding, except programs on a short list that give no access by themselves
(`mount`, `reboot`, `syslogd` and others), `inetd` with its usual file, and commands that start nothing, such as
`start-stop-daemon -K`. Behind a network port, `chroot` or similar the programs of the list give `ISA-PROGRAM` too. `mdev`,
`ifup`, `ifdown` and `modprobe` are not on the list, because they run commands from their own configuration.

If a command text names `nc`, `socat` or `/dev/tcp/`, all its commands are judged as if a port led to them.

In `inetd.conf`, `argv[0]` decides for BusyBox and `tcpd`. If it names a shell or listed service behind another path,
the result is `ISA-UNCLEAR`, because the path can be a link to BusyBox.

### Programs that start others

The options come from the manual pages (all read on 2026-12-23, listed in `THIRD_PARTY_NOTICES.md` of the crate).

| Kind | Programs |
|---|---|
| Shell commands | `exec`, `command`, `builtin` |
| Limits, priority, terminal, environment | `env`, `nice`, `ionice`, `nohup`, `setsid`, `cttyhack`, `time`, `timeout`, `stdbuf`, `chrt`, `taskset`, `uclampset`, `choom`, `prlimit`, `setarch`, `linux32`, `linux64`, `softlimit`, `envdir`, `openvt`, `flock` |
| User and rights | `su`, `runuser`, `sudo`, `doas`, `su-exec`, `gosu`, `setuidgid`, `envuidgid`, `chpst`, `s6-setuidgid`, `s6-envuidgid`, `s6-applyuidgid`, `setpriv`, `capsh` |
| Namespaces and directory trees | `chroot`, `switch_root`, `unshare`, `nsenter`, `ip netns exec`, `ip vrf exec` |
| Connects the program with a port | `tcpsvd`, `udpsvd` |
| Not followed, always `ISA-UNCLEAR` | `firejail`, `systemd-run`, `run0`, `sg`, `newgrp` |

- Letters can stand in a group, long names can be shortened as long as only one fits, and `--` ends the options.
- An optional value counts only in the same word: in `unshare --mount /bin/sh` the shell is the program. If the letters
  behind such an option can be read in two ways that lead to different programs, the command is unclear.
- An unknown option, a missing value or a missing program is `ISA-UNCLEAR`.
- Without a program, `cttyhack`, `setarch`, `linux32`, `linux64`, `chroot`, `unshare`, `nsenter` and `openvt` start a
  shell, and so do `su` and `runuser` without `-u`, `sudo -s`, `sudo -i`, `doas -s` and `capsh --`.
- `su` and `runuser` give the words behind the user to the shell. `su USER FILE` therefore starts a script. In toybox
  (Android) these words are a program and its arguments. So a shell or a listed service directly behind the user is
  followed as the program, and one named further behind makes the command `ISA-UNCLEAR`.
- A shell named by an option (`su -s`, `capsh --shell`) that is not known as one is `ISA-UNCLEAR`.
- Options that print something or change a running process (`--help`, `sudo -l`, `ionice -p`) start nothing.
  `switch_root -h` is followed: it prints help in util-linux, but toybox starts the program.
- A variable in the place of the object of `ip`, or of the word behind `netns` or `vrf`, is `ISA-UNCLEAR`, because it
  can be `exec`.
- The files are not those of the image behind `chroot`, `switch_root`, `chpst -/`, `nsenter` with `-a`, `-m` or `-r`,
  `sudo -R`, `unshare -R`, `capsh --chroot` and `ip netns exec`.
- Another user or other rights neither raise nor lower a severity. `ISA-ROOT` is about the user at the start.
- From BusyBox: `chpst -/`, `timeout -t` (older versions), `switch_root -c`, `flock FILE -c`.

## Public API (sketch)

```rust
pub enum FileInput<'a> { Supplied(&'a [u8]), Absent, NotSupplied }
pub struct InitFiles<'a> { pub inittab: FileInput<'a>, pub inetd_conf: FileInput<'a> }
pub enum ImagePurpose { Release, Development }
pub fn audit_init_files<const N: usize>(&InitFiles, ImagePurpose) -> Report<N>;
pub fn visit_findings(&InitFiles, ImagePurpose, impl FnMut(Finding));
pub struct Finding { severity, kind: FindingKind, file: InitFile, line: Option<u32> }
```

## Findings and severities

The list is in the package README. Severities are this crate's own judgement.

- **Access at the console** is High for a release image and Info for a development image. Nothing else depends on
  the purpose: a service on the network is reachable in a development network too.
- **`askfirst`** has the same severity as `respawn`: it asks for no password.
- **A login at the console** is Info: it is as good as the accounts (`account-file-audit`).
- **`sulogin --force`** starts a root shell without a password if root is locked, according to `sulogin(8)`.
  That is the state `account-file-audit` accepts for root.
- **Telnet, rsh, rlogin, rexec** are High; FTP and TFTP Medium; finger Low.
- **Small services over UDP** are Medium, over TCP Low. NetBSD `inetd(8)` advises against echo, discard and chargen.

## Invariants

- No panic on any input. Loops are bounded by the input length, nesting by a constant.
- No public type holds or prints text of the files. `FileInput` prints only the length.
- Dropped findings are counted and count for the highest severity.

## Error model

The audit cannot fail. What cannot be read is a finding.

## Dependencies / features

None at run time. `alloc` and `std` are reserved. Dev: `proptest`. Fuzz: `libfuzzer-sys`.

## Licensing rationale

Independent implementation. BSD sources and one MIT crate were read for behaviour. No code and no example text was
copied.

## Threat model

- Hostile file: bounded work, checked access.
- Passwords and names in command lines: findings carry only a kind and a line.
- Spellings that avoid a finding: paths, `..`, quotes, wrappers, BusyBox applets, `argv[0]` in inetd.conf, port
  numbers instead of names. A renamed or linked program cannot be recognised; it gives `ISA-PROGRAM`.

## Acceptance cases

1. A usual image (rcS, getty with login, umount, reboot) has only Info findings.
2. Each finding occurs in a test with severity and line.
3. A console shell is found through each spelling: `-/bin/sh`, quotes, `exec`, `busybox sh`, `env`, `setsid cttyhack`,
   `sh -c`, `getty -n -l`, `start-stop-daemon`, `runuser -u`, `sudo -s`, `unshare`.
4. No marker word in a command line occurs in any output.
5. Limits at the boundary: 512 and 513 lines, 65,536 and 65,537 bytes, 1024 and 1025 bytes per line.

## Validation status

NOT_RUN.
