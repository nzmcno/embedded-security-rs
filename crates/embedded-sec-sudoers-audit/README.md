# embedded-sec-sudoers-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks who may act as root on your own device or in your own firmware image. You supply the text of `/etc/sudoers` with the files it includes, or of `/etc/doas.conf`. You get findings with a stable code, a severity and a line number for rules that give away more than they seem to.

The crate runs nothing and opens no files. It does not decide whether a person may do something.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_sudoers_audit::{audit_sudoers, File, FindingKind, Policy, Program, Version};

// NOPASSWD was meant for the first command only.
let text = b"
Defaults secure_path=/usr/sbin:/usr/bin:/sbin:/bin
operator ALL = NOPASSWD: /sbin/reboot, /usr/bin/vi /etc/motd
";
let policy = Policy::new(Program::Sudo(Version::new(1, 9, 17, 2)));

// Room for 32 findings.
let findings = audit_sudoers::<32>(&[File::new("/etc/sudoers", text)], &policy);

assert_eq!(findings.contains(FindingKind::NoPasswordCarried), Some(true));
assert_eq!(findings.contains(FindingKind::CommandFullNoPassword), Some(true));
```

`examples/audit.rs` audits `examples/sudoers` and two texts with mistakes. For the first one, worked out by hand:

```text
[info] SDO-ALL-PASSWORD: file 0, line 10: every command with a password
```

## API

| Item | Purpose |
|---|---|
| `audit_sudoers::<N>(&[File], &Policy)` | The first text is the main one. Includes find the others by name |
| `audit_doas::<N>(&[u8], &Policy)` | The text of `doas.conf` |
| `File::new(name, text)` | `name` is the full path on the device. sudo skips some names in a directory |
| `Policy::new(program)` | `Program::Sudo(Version)`, `SudoRs` or `Unknown`. `sudo -V` prints the version. Unknown is judged like the worst version of the original sudo |
| `.with_administrators(&["%wheel"])` | who is meant to have full rights **with** a password. Groups begin with `%`, also for doas |
| `.with_shared_groups(&["staff"])` | groups that all or most users are in. `users` and `everyone` always count |
| `.with_all_files()` | the texts include every file that sudo reads |
| `Findings<N>` | `iter`, `len`, `dropped`, `highest_severity`, and `contains`, which is `None` if dropped findings leave it open |

## Before you change this

A mistake can lock you out of root. sudo before 1.9.3 refuses everybody after one wrong line, and so does doas.

1. **Keep a root shell open** in a second session until everything below works. On a device, keep a serial console ready, too.
2. Keep a copy of the old files.
3. Change sudoers files only with `visudo`, or `visudo -f <file>` for files in `sudoers.d`. It checks the text before it replaces the old one.
4. Check the whole set with `visudo -c`. For doas, use `doas -C /etc/doas.conf`. With a command behind it, it also says which answer a rule gives.
5. **Then test from a new session**, as the user concerned: `sudo -k`, `sudo -l`, and each command that has to work and that must not. A session that has just given its password proves nothing.
6. Before you remove `NOPASSWD`, make sure that the user has a password and knows it. With `rootpw` or `targetpw`, the password of another account is asked for, and that account needs one, too.
7. The files have to belong to root, and nobody else may write them. Otherwise sudo or doas refuses to work.
8. Replace a refusal after `ALL` by a list of what is allowed. Expect that something is missing in the first version.
9. `secure_path` and `use_pty` can change how scripts behave that call sudo. Try them.

Only when the test from the new session has worked, close the root shell.

## What stays out of the results

Names of users, groups and hosts, paths, arguments, aliases and every other text of the input. Names of programs, options and variables come from the crate's own tables. `File` and `Policy` print only counts. The internal types that hold text have no `Debug`.

A finding still tells how somebody becomes root on a device. Keep findings private until this is repaired.

## Findings

The severities are this crate's own. High: full rights without a password or for everybody, or not judged completely. Medium: full rights with a password, a missing protection, or a text that does not mean what it seems to say. Low: weaker than it could be, or a detail is unclear. Info: worth knowing.

### Full rights

A program that leads to full rights counts like `ALL`. This severity is called "full" below.

| Who | No password | Own password | Password of root or the target user |
|---|---|---|---|
| everybody, or a shared group | High | High | Low |
| a user or another group | High | Medium | Low |
| administrators of the policy | High | Info | Info |
| root, or a rule only as oneself (`()`) | none | none | none |

One step lower if the command runs as another user than root, whose rights are not known. Medium for a user with a password agrees with `AFA-GROUP-MEMBER` in `embedded-sec-account-file-audit`.

| Code | Severity | When |
|---|---|---|
| `SDO-ALL-EVERYONE`, `SDO-ALL-NOPASSWD`, `SDO-ALL-PASSWORD` | full | every command: for everybody; without a password; with one |
| `SDO-COMMAND-FULL`, `SDO-COMMAND-FULL-NOPASSWD` | full | the named program leads to full rights with these arguments; see "How commands are judged" |
| `SDO-COMMAND-DIRECTORY` | full | path that ends in `/` or `/*` |
| `SDO-COMMAND-WRITABLE` | full | program or script below `/tmp`, `/var/tmp`, `/usr/tmp`, `/home`, `/media`, `/dev/shm`, `/dev/mqueue`, `/run/user`, `/run/lock`, `/run/media`, `/run/shm`, `/var/lock` or the same in `/var/run` |
| `SDO-EDIT-FULL` | full | `sudoedit` for any file, a relative one, one in such a directory, or one that decides about rights |
| `SDO-EDIT-VERSION` | full | `sudoedit` for another file, with sudo 1.8.0 to 1.9.12p1 (CVE-2023-22809) |
| `SDO-RULE-ENVIRONMENT` | full | `SETENV`, `setenv`, a kept dangerous variable, or `keepenv` and `setenv` of doas, on a command that is otherwise limited. Once per rule for sudo, and again if a later command makes it more serious |
| `SDO-RULE-CHROOT` | full, at least Low, for `CHROOT=*`, a writable directory, or any `CHROOT` with sudo 1.9.8 to 1.9.13p1 (CVE-2023-27320); High for the first two in `runchroot`; else Low | sudo has called this support outdated since 1.9.17p1 |
| `SDO-RUNAS-NOT-ROOT` | full, as root | `(ALL, !root)` before sudo 1.8.28 (CVE-2019-14287) |
| `SDO-COMMAND-READS` | full, one step lower | program that shows files: any, or one that usually holds secrets |
| `SDO-COMMAND-NOT-JUDGED` | full, one step lower | regular expression as path, a path with `..`, `.` or `//`, or longer than 512 bytes |
| `SDO-COMMAND-REVIEW` | Low; Info for administrators | the fixed arguments of the named program decide, or a checksum. Look at it by hand |

### Rules

| Code | Severity | When |
|---|---|---|
| `SDO-COMMAND-UNKNOWN` | Low | the program is not in the table. **This says nothing about its danger**, also not without a password. Reported once with the number of places |
| `SDO-ARGUMENT-WILDCARD` | Low; Info for administrators | `*`, `?` or `[` in the arguments of such a program, or of one to review |
| `SDO-EVERYONE` | Low | rule for everybody that does not allow everything |
| `SDO-NOPASSWD-CARRIED` | Info | `NOPASSWD` from an earlier command of the list, once per list |
| `SDO-REFUSAL` | Medium | `!command` or `deny … cmd`. Once per rule |
| `SDO-REFUSAL-CANCELLED` | Medium | a later part or rule can allow it again, since the last match counts |
| `SDO-HOST-LIMIT` | Medium for sudo 1.8.8 to 1.9.17 (CVE-2025-32462), else Low | another host than `ALL`. The rule is judged as if it held |
| `SDO-RULE-CWD` | Low | `CWD=*` or `runcwd=*` |
| `SDO-SECRET` | Medium | a guess from names such as `password=` in arguments, `env_keep` and `setenv`. Users see their rules with `sudo -l` |

### Defaults

For options, the last global setting counts. Settings for a user, host, command or run-as user are judged one by one. Settings only for root are not reported.

| Code | Severity | When |
|---|---|---|
| `SDO-AUTH-OFF` | High; Low for commands that do not lead to full rights | `!authenticate` |
| `SDO-EXEMPT-GROUP` | High | `exempt_group` |
| `SDO-PASSWORD-ROOT` | Low | `rootpw`, `targetpw`, `runaspw` |
| `SDO-PASSWORD-TRIES` | Low | `passwd_tries` over 10, this crate's own limit |
| `SDO-PASSWORD-FEEDBACK` | High for sudo 1.7.1 to 1.8.30 (CVE-2019-18634), else Low; none for sudo-rs | `pwfeedback` |
| `SDO-TIMESTAMP-LONG` | Medium: a day and more, or for ever. Low: over an hour | `timestamp_timeout`. The limits are this crate's own |
| `SDO-TIMESTAMP-SHARED` | Medium | `timestamp_type=global`, `!tty_tickets` |
| `SDO-LIST-NOPASSWD` | Low | `listpw` or `verifypw` is `never` or off |
| `SDO-ENV-OFF` | Medium; High if `env_delete` is changed, too | `!env_reset` |
| `SDO-ENV-KEEP` | Medium: names code to load or run. Low: `HOME`, `PATH`, `EDITOR` and similar | `env_keep`, `env_check` |
| `SDO-ENV-UNKNOWN` | Info | a kept variable that is not in the tables |
| `SDO-ENV-SETENV` | Medium | `setenv` |
| `SDO-PATH-MISSING` | Medium | no global `secure_path`. It can be compiled in |
| `SDO-PATH-OPEN` | High | entry that is empty, relative or in a writable directory |
| `SDO-FILE-WRITABLE` | High; Medium for logs and `restricted_env_file` | an include, `editor`, `env_file`, `mailerpath`, `timestampdir`, `logfile` or `iolog_dir` in a writable directory |
| `SDO-PTY-OFF` | Low | `!use_pty`, or not set before sudo 1.9.14 |
| `SDO-LOG-OFF` | Low | `!syslog` or priority `none`, without a global `logfile` |
| `SDO-DEFAULT-WEAK` | Medium: `sudoedit_follow`, `!sudoedit_checkdir`, tag `FOLLOW`. Low: others such as `visiblepw`, `!ignore_dot`, `!log_denied` | option that lowers the protection |
| `SDO-DEFAULT-REVIEW` | Low | option that can change the result and is not judged, such as `pam_service` |
| `SDO-DEFAULT-UNKNOWN`, `SDO-DEFAULT-VALUE` | Medium | misspelled, not known to sudo-rs, or a wrong value. sudo ignores it, so a protection may be missing |

### Texts, includes and aliases

| Code | Severity | When |
|---|---|---|
| `SDO-NO-FILE`, `SDO-UTF16` | High | no text; UTF-16 text, not judged |
| `SDO-SYNTAX` | High | the line cannot be read, or a file includes itself. What stands before the error is judged, and so are the next lines; the settings of such a line do not count for the rules. Older sudo and doas refuse everything. For doas, also a last rule without a line feed behind it |
| `SDO-COMMAND-PATH` | High | command without `/` |
| `SDO-LIMIT` | High | more than 64 texts, 64 aliases, 32 refusals, 16 includes or aliases inside each other, 4 MiB read again for aliases, or 512 bytes in the value of an option. Also for a text that is included twice: it is read only the first time, but its settings count again later |
| `SDO-INCLUDE` | High; Info with `with_all_files`, but not for a path with `%h` | the text of an include was not given. sudo puts the name of the host in for `%h`; the crate does not know it. Give the text a name with `%h`, too |
| `SDO-INCLUDE-DIR` | Low; none with `with_all_files` | the directory can hold more files than were given |
| `SDO-INCLUDE-COMMENT` | Medium | `#include` with blanks in front of it or without one behind it |
| `SDO-FILE-SKIPPED` | Medium | the name has a dot or ends in `~`, so sudo does not read the file. Not judged |
| `SDO-FILE-NOT-INCLUDED` | Medium | no include names the text. It is judged all the same. Leave it out if sudo does not read it |
| `SDO-FILE-EMPTY` | Low | no rules and no settings in all texts |
| `SDO-NUL-BYTE`, `SDO-BYTE-ORDER-MARK`, `SDO-MISLEADING-CHAR` | Medium | characters that a reader does not see |
| `SDO-NOT-SUPPORTED` | Medium | the version, or sudo-rs, does not know it and refuses the line |
| `SDO-ALIAS-UNDEFINED`, `SDO-ALIAS-TWICE`, `SDO-ALIAS-LOOP` | Medium | the rule does not mean what it seems to say |
| `SDO-ALIAS-UNUSED` | Low | never named |
| `SDO-VERSION-VULNERABLE` | High | sudo 1.7.7 to 1.7.10p9, 1.8.2 to 1.8.31p2, 1.9.0 to 1.9.5p1 (CVE-2021-3156), 1.9.14 to 1.9.17 (CVE-2025-32463) |
| `SDO-VERSION-UNKNOWN` | Low | `Program::Unknown`, sudoers only |

### Only doas

| Code | Severity | When |
|---|---|---|
| `SDO-DOAS-WILDCARD` | Medium | `*`, `?` or `[` in a command or argument. A rule fits less than it seems to, and a refusal, too |
| `SDO-DOAS-PATH` | Low | command without `/`. `deny … cmd su` does not refuse the same program by its full path |
| `SDO-DOAS-ENV` | Low | `keepenv` or a dangerous variable where the rule gives full rights anyway; a variable such as `HOME` in every rule |
| `SDO-DOAS-NOLOG` | Low | `nolog` |

## How commands are judged

The table has 400 programs. It is this crate's own and says only **that** a program leads to more rights.

| Category | Examples | Full rights |
|---|---|---|
| editors, pagers, programs with commands of their own | `vi`, `less`, `gdb` | always, except for pagers with a fixed `--no-pager` |
| shells, interpreters | `sh`, `python` | unless the first argument is a fixed script, or a shell starts a fixed program |
| changing user, accounts | `su`, `passwd` | unless fixed arguments name another user than root |
| writing files, packages, services, containers, kernel and boot, network | `cp`, `tar`, `apt`, `systemctl`, `docker`, `mount`, `curl` | without arguments in the rule, or with a wildcard. Fixed ones: review, with the exceptions below |
| starting other programs | `env`, `find`, `timeout`, `busybox` | the same, and if a fixed argument is such a shell or editor |
| showing files | `cat`, `grep` | reading only |
| harmless | `reboot`, `id` | never |

Fixed arguments give full rights if they

- open an editor or a pager: `systemctl status`, `systemctl edit`, `crontab -e`, `git log` and similar. `--no-pager` makes a pager one to review;
- let `tee` write a file that decides about rights;
- take something from a place where users can write into the system: a package, a kernel module, a service, or a copy to such a file. Not for `mount`.

`""` behind a command allows no arguments. A few programs, such as `systemctl` and `crontab`, lead to full rights even then.

Names: a version or a variant at the end does not count, so `python3.11` is `python`, `vim.tiny` is `vim` and `mkfs.ext4` is `mkfs`; `su.sh` is a script and unknown. A program counts as harmless only below `/bin`, `/sbin`, `/usr/bin` and `/usr/sbin`; in other directories the same name is unknown. `NOEXEC` and `INTERCEPT` never lower a severity, since they do not work with every program.

## Limitations

- **A result without High or Medium findings does not mean that the rules are safe.** It covers only the texts you supplied and only what is listed above.
- **An unknown program gives only a Low finding**, also without a password. Your own scripts are such programs. Whether one leads to full rights depends on what it does.
- **Not visible:** who is in a group, which shell or password an account has, file permissions, links, what a script does, how sudo was built, `sudo.conf`, plugins, rules from LDAP or SSSD, PAM, and whether the device uses this file at all.
- Distributions repair old versions without changing the number. The version findings do not see that. Only the vulnerabilities named above are known to the crate.
- sudo-rs reads `/etc/sudoers-rs` instead of `/etc/sudoers` if it exists.
- A later rule that asks for a password and so cancels an earlier `NOPASSWD` is not taken into account. Neither are dates (`NOTBEFORE`, `NOTAFTER`) and `TIMEOUT`. The result can be too severe.
- A rule for one host is judged as if this were the host.
- Settings for one user, host or command do not change the severity of the rules. They have findings of their own.
- `env_keep -=` does not take back an earlier `+=` in the result.
- Refusals are compared with later rules by names and paths. Two different users count as different, also if they are the same person; a group can hold anybody.
- `[…]` in a wildcard counts as any character.
- **Fixed arguments are judged only roughly.** Low for `SDO-COMMAND-REVIEW` does not mean that they are safe.
- A regular expression as a path can fit every program and is only one step below full rights.
- A checksum lowers a program in a writable place to Low. The manual of sudo warns that a user who can write the program itself may replace it between the check and the start.
- Regular expressions in arguments count like a wildcard for known programs.
- Secrets are guessed from names. A password without a telling name is not found.
- OpenDoas 6.8.2 is the model for doas. The doas of OpenBSD has the same grammar by its manual page; its source was not read. `persist` gives no finding.
- sudo before 1.8.20 was studied only in the release notes.

`embedded-sec-account-file-audit` judges accounts and groups, `embedded-sec-systemd-unit-audit` and `embedded-sec-init-service-audit` what root starts.

## Resource estimates

Estimates from the source for a 32-bit target, not measured.

| Resource | Estimate |
|---|---|
| Heap | none |
| `Findings<32>` | about 1.3 KB (40 bytes each) |
| Other stack | about 12 KB: 2.5 KB for 64 aliases, perhaps twice if the compiler copies them, 2 KB for 32 refusals, 1 KB for open includes, 0.7 KB for options, up to 2 KB for copies of a path, arguments and a value, the rest for aliases inside each other and calls. Too much for the default main task of many ESP32 projects; give it a task of its own |
| Flash | about 5 KB for codes and messages and 15 KB for the tables with their names, plus code |
| Time | the texts are read twice. Aliases are read again where they are used, up to 4 MiB in all. Each allowed command is compared with up to 32 refusals, each unknown path with the table |

The texts have to be in memory as a whole.

## Reused and new

No crate was found that judges sudoers files or `doas.conf` in `no_std` without repeating their text. sudo-rs has a parser, but it is not public and needs std. Everything here is new. The sources of sudo, sudo-rs and OpenDoas were read to learn the rules; no code and no text was copied. See `THIRD_PARTY_NOTICES.md` and `../../specifications/sudoers-audit.md`.

## Validation

NOT_RUN. See `docs/validation.md`.
