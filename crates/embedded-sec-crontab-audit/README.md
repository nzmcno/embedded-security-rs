# embedded-sec-crontab-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Judges the crontabs of your own device or firmware image: `/etc/crontab`, files in `/etc/cron.d`, crontabs of single accounts such as `/etc/crontabs/root`, `/etc/anacrontab`, `cron.allow` and `cron.deny`. You supply the texts and say which cron program reads them. You get findings with a stable code, a severity and a line number for jobs that let others decide what root runs, and for lines that do not do what they seem to say.

The crate runs nothing and opens no files.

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
use embedded_sec_crontab_audit::{audit_crontabs, CronProgram, File, FileKind, FindingKind, Severity};

let system = b"PATH=/usr/bin:/bin\n*/5 * * * * root /tmp/check.sh\n";
let files = [File::new(FileKind::System, "crontab", system)];

// Room for 32 findings.
let findings = audit_crontabs::<32>(&files, CronProgram::Debian);

assert_eq!(findings.contains(FindingKind::ProgramWritable), Some(true));
assert_eq!(findings.highest_severity(), Some(Severity::High));
```

`examples/audit.rs` judges a usual crontab and one with mistakes. For the second one, worked out by hand:

```text
[high] CTB-PROGRAM-WRITABLE: file 0, line 1: program is in a place where others can usually write
[low] CTB-REBOOT-PLACE: file 0, line 1: job at the start uses a program from a place that may be empty or missing then
[high] CTB-WILDCARD: file 0, line 2: wildcard at the start of an argument: the names of files can count as options
[medium] CTB-PERCENT: file 0, line 3: % without a backslash ends the command in most cron programs, the rest becomes its input
[medium] CTB-UNCLEAR: file 0, line 3: cannot be followed by this crate, look at it by hand
[high] CTB-USER-MISSING: file 0, line 4: account is missing in front of the command
[info] CTB-NOT-JUDGED: file 0, line 1: starts a program or script that this crate knows nothing about (3 places)
[info] CTB-ROOT: file 0, line 1: job runs as root, some may not need it (4 places)
```

## API

| Item | Purpose |
|---|---|
| `audit_crontabs::<N>(&[File], CronProgram)` | Judges all texts. Give all files of a device together |
| `File::new(kind, name, text)` | `name` is the file name. It counts for files in `cron.d`, since some names are skipped, and for the crontab of an account, where it is the account. An empty name counts as root |
| `FileKind` | `System`, `Directory` (`cron.d`), `User`, `Anacrontab`, `Allow`, `Deny` |
| `CronProgram` | `Debian`, `Cronie`, `BusyBox`, `Dcron`, or `Unknown`, which is judged like the worst one |
| `Findings<N>` | `iter`, `len`, `dropped`, `highest_severity`, and `contains`, which is `None` if dropped findings leave it open |

## Before you change this

Jobs of cron fail silently. After a wrong change, backups, updates or the renewal of certificates can stop, and nobody notices for weeks.

1. **Write down what each job does and how you see that it ran**, such as the date of the last backup or of a certificate. Keep a copy of the old files outside `/etc/cron.d`, where a copy could be read as a crontab.
2. **Check the form of a new text before you install it.** The cron of Debian ignores the *whole* file after one wrong line. In Debian, `crontab -n <file>` checks a text without installing it. In cronie it is `crontab -T <file>`; `-n` has another meaning there and changes a setting. Both check crontabs of accounts: they do not see a missing or wrong account in `/etc/crontab` or `cron.d`. BusyBox has no such check in its help text.
3. `crontab <file>` replaces the whole crontab of the account, and `crontab -r` removes it without a question. Save the output of `crontab -l` first.
4. **Try each changed command in the environment of cron**, which is much smaller than that of a login: as the right account, with `/bin/sh`, and with the `PATH` of the crontab. Run only commands that may run now, not a backup in the middle of the day.
5. If you move a script out of a writable place, compare it with a copy you trust first. Somebody may have changed it. Then give it and all directories above it to root, writable for nobody else. Copy it instead of moving it, so that owner and rights are new, and look at them.
6. `PATH`, `SHELL`, `HOME` and `MAILTO` count for all lines behind them, also for those you did not mean to change.
7. Moving a job from root to another account can take away rights it needs, such as reading a key. Test this with the real job.
8. If a password was in the text, moving it to a file is not enough. Change it, since others may have seen it. Give the new file to the account, readable for nobody else.
9. End the last line with a line feed.
10. **Then look whether it runs.** Read the log of cron after the change, wait for the next time of the job, and look at its result as in step 1. Some cron programs may need a restart to see a changed file.

## Owners and rights

The crate sees only texts. Check on the device:

| Program | What it asks for |
|---|---|
| Debian | `/etc/crontab` and files in `cron.d` belong to root and are not writable for group and others. A link counts only if it and its target belong to root |
| cronie | the same, a regular file that its owner can read and nobody can execute; a crontab of an account belongs to it or to root and has one hard link. The option `-p` of `crond` switches this off |
| BusyBox | not in its help text. By a comment in another project, the file has the name of an account and belongs to root. Not verified |
| dcron | not checked |

Scripts in `cron.daily` and similar are started by `run-parts`. That of Debian takes only names of letters, digits, `_` and `-`, so `backup.sh` never runs, and only files that are executable. Look at the owners of the scripts and of all directories above them.

On OpenWrt, `/var` is usually a link to `/tmp`. The crate does not know this.

## What stays out of the results

Commands, paths, accounts, hosts, addresses, secrets and every other text of the input. Names of settings and time fields in findings come from tables of the crate. `File` prints its kind and two lengths. The internal types that hold text have no `Debug`.

A finding still tells where a device is weak. Keep findings private until this is repaired.

## Findings

The severities are this crate's own. "Root/other" gives the severity for a job of root and for one of another account.

### Commands

| Code | Severity | When |
|---|---|---|
| `CTB-PROGRAM-WRITABLE` | High / Medium | the program is in a writable place, also by `cd` or as `SHELL`, or is searched there because of `PATH` |
| `CTB-SCRIPT-WRITABLE` | High / Medium | the same for a script of a shell or interpreter, a file behind `.` or `source`, the input of a shell, a directory for `run-parts`, or a file for `make`, `logrotate` and similar |
| `CTB-ARGUMENT-WRITABLE` | Low; Info for programs that only read, write or remove files, once per file | other argument in a writable place |
| `CTB-OUTPUT-WRITABLE` | Medium / Low | output or download to a writable place |
| `CTB-OUTPUT-OFF` | Info, once per file | error messages go to `/dev/null` |
| `CTB-REBOOT-PLACE` | Low | `@reboot` with a program or script from a writable place |
| `CTB-WILDCARD` | in a writable directory: High / Medium for programs such as `tar`, `chown` and `rsync`, Medium / Low for unknown ones; elsewhere Medium / Low for the first group; else Low | argument that begins with `*`, `?` or `[`. `./*` or `--` in front avoids it |
| `CTB-DOWNLOAD-RUN` | Medium / Low | something is fetched and run: by a pipe, `$( )`, `<( )`, or as a file in the same line |
| `CTB-DOWNLOAD-RUN-OPEN` | High / Medium | the same over http, without a check of the certificate, or from an address that is not known here |
| `CTB-DOWNLOAD-CLEAR` | Low | fetched without encryption |
| `CTB-CHECK-OFF` | Medium / Low | options such as `--insecure` or `StrictHostKeyChecking=no`, and variables with the same effect |
| `CTB-NETWORK-TOOL` | High / Medium if it starts a program, else Medium / Low; High / Medium for `/dev/tcp` | `nc`, `socat` and similar |
| `CTB-RIGHTS-OPEN` | Medium | `chmod` that lets everybody write, or sets the bits for the owner or group |
| `CTB-SECRET` | Medium | a guess from names such as `password` and from `user:password@` |
| `CTB-UNCLEAR` | Medium / Low; High / Medium if a writable place is involved; Low for code of other languages in the line | the crate cannot follow it. **Look at it by hand** |
| `CTB-NOT-JUDGED` | Info, once per file | starts programs or scripts that the crate does not know. **This says nothing about their danger** |
| `CTB-ROOT` | Info, once per file | jobs of root in files with a column for the account |

### Lines and times

| Code | Severity | When |
|---|---|---|
| `CTB-LINE-SYNTAX` | High for Debian and `Unknown`, else Medium | the line cannot be read. If it has a command, that is judged all the same |
| `CTB-NEWLINE` | High for Debian and `Unknown`, Medium for cronie and dcron, Low for anacron, none for BusyBox | the last line has no line feed |
| `CTB-USER-MISSING` | High for Debian and `Unknown`, else Medium | no account in front of the command, or a word that is surely a command |
| `CTB-USER-EXTRA` | Medium | `root`, `nobody`, `www-data` or the account itself in front of the command, where no account belongs |
| `CTB-TIME-NEVER` | Medium | a date that does not exist, or a backwards range in Debian |
| `CTB-TIME-DAYS` | Low | day of month and day of week together. If both do not begin with `*`, one is enough |
| `CTB-TIME-STEP` | Low | for example `*/90` for minutes |
| `CTB-EVERY-MINUTE` | Info | two or more jobs in all files |
| `CTB-PERCENT` | Medium | `%` without a backslash. Debian, cronie and `Unknown` |

### Settings

| Code | Severity | When |
|---|---|---|
| `CTB-PATH-OPEN` | High / Medium | an entry in a writable place |
| `CTB-PATH-RELATIVE` | Medium / Low | an empty or relative entry |
| `CTB-PATH-VARIABLE` | Medium | `$` or `~`, which cron does not replace |
| `CTB-SHELL` | Medium | not a usual shell in a usual place |
| `CTB-ENV-WRITABLE` | High / Medium | `HOME`, `LD_PRELOAD`, `PYTHONPATH` and similar with a writable place |
| `CTB-ENV-VARIABLE` | Low | `$` or `~` in another value |
| `CTB-ENV-NAME` | Low | almost the name of a setting, such as `MAIL_TO` |
| `CTB-ENV-NO-EFFECT` | Low | the program does not read it, such as `CRON_TZ` in Debian |
| `CTB-MAIL-VALUE`, `CTB-MAIL-OUTSIDE` | Low | `MAILTO` that cannot be used; with another host |
| `CTB-MAIL-OFF` | Info | `MAILTO=""` |

### Files

| Code | Severity | When |
|---|---|---|
| `CTB-NO-FILE`, `CTB-UTF16` | High | no text; UTF-16, not judged |
| `CTB-NUL-BYTE` | High | the line is judged, but cron programs end it there |
| `CTB-LINE-LONG` | High | more than 1024 bytes, not judged |
| `CTB-LIMIT` | High: over 20,000 lines, or more findings in a line than fit. Medium: a second `cron.allow` or `cron.deny`. Low: over 256 names in one | not everything was judged |
| `CTB-BYTE-ORDER-MARK`, `CTB-CARRIAGE-RETURN`, `CTB-MISLEADING-CHAR` | Medium | characters that a reader does not see |
| `CTB-FILE-NOT-READ` | Medium | BusyBox reads neither `/etc/crontab` nor `cron.d`, and the manual of dcron does not name `/etc/crontab`. Not judged |
| `CTB-FILE-SKIPPED` | Medium, not judged; Low for `Unknown`, judged | the program does not read a file with this name |
| `CTB-FILE-BACKUP` | Medium | a name such as `job.bak` or `job.disabled` that is read |
| `CTB-FILE-EMPTY` | Info | no jobs and no settings |
| `CTB-ACCESS-LINE` | Medium in `cron.deny`, Low in `cron.allow` | not the name of one account. `ALL` is no wildcard |
| `CTB-ACCESS-CONFLICT` | Medium | the same name in both. It is allowed |
| `CTB-ACCESS-IGNORED` | Low | names in `cron.deny` next to a `cron.allow` |
| `CTB-ACCESS-OPEN` | Info | only `cron.deny` |

A usual crontab of Debian, cronie or OpenWrt should give only Low and Info. The tests hold synthetic texts of this form.

## How commands are judged

**Writable place:** `/tmp`, `/var/tmp`, `/usr/tmp`, `/home`, `/media`, `/dev/shm`, `/dev/mqueue`, `/run/user`, `/run/lock`, `/run/media`, `/run/shm`, the same four in `/var/run`, `/var/lock`, and below `/mnt` names that begin with `usb`, `sd`, `mmcblk` or `removable`. This is the list of `embedded-sec-sudoers-audit` with `/mnt` added. For another account than root, its own directory in `/home` does not count. `..` and double slashes are resolved, links are not known.

**Followed:** quotes and backslashes, `;`, `&`, `&&`, `|`, `||`, groups, redirections, `$( )`, backquotes, `<( )`, words such as `if` and `then`, `NAME=value` in front of a program, `cd`, `sh -c`, `su -c`, `flock -c`, `trap`, `eval` with one word, `find -exec`, `xargs`, `run-parts`, and 28 programs that start others, such as `env`, `nice`, `ionice`, `timeout`, `flock` and `sudo`. Every command counts, also behind a condition that is never true.

**Not followed, with a finding:** variables and wildcards in the name of a program, options of these programs that are not in the table, `eval` with several words, `$'…'`, backslashes inside backquotes, `systemd-run`, `at`, `screen` and similar, and everything beyond the limits.

## Limitations

- **A result without High or Medium findings does not mean that the jobs are safe.** It covers only the texts you supplied and only what is listed above.
- **Not visible:** what a script does, owners and rights, links, how a directory is mounted, whether an account exists, other accounts with the number of root, options with which cron was started, and the content of `cron.daily`.
- **How BusyBox crond reads a file is second hand.** Its source is under the GPL and was not opened. Joined lines, the three settings and the ignored `%` come from comments in another project and were not verified.
- dcron is known only from its manual. What it does with a wrong line and a missing line feed is assumed.
- Debian: with the option `-l`, cron reads more names in `cron.d`. This is not taken into account.
- The home directory of an account is taken as safe, and `/root`, `/opt` and `/srv` too. If others can write there, the crate does not know.
- A variable that names a writable place, such as `LOG=/tmp/x` with `> $LOG` behind it, gives no finding for the output. As a program it gives `CTB-UNCLEAR`.
- An archive or package that is fetched, unpacked and then run is not recognised as a download that is run.
- Commands for another host, as with `ssh`, are not judged.
- `cd` behind `&&` or in an `if` counts as done. If it fails, a command behind it can run elsewhere.
- Settings behind the last job have no effect and are judged all the same.
- Secrets are guessed from names. One without a telling name is not found.
- The name of a program decides what it is. A script with the name `tar` counts as `tar`.
- With `SHELL` set to another shell, commands are still read as for `sh`.
- `cron.allow` and `cron.deny` only decide who may use the program `crontab`. Crontabs that exist go on running. If neither exists, cronie allows only root; what other programs do depends on how they were built.
- The crate finds careless lines. It is no search for intruders.

`embedded-sec-init-service-audit` and `embedded-sec-systemd-unit-audit` judge what starts at boot, also timers of systemd.

## Resource estimates

Estimates from the source for a 32-bit target, not measured.

| Resource | Estimate |
|---|---|
| Heap | none |
| `Findings<32>` | about 0.9 KB (28 bytes each) |
| Other stack | about 8 KB: 3 KB for the line and its words, 0.9 KB for the findings of a line, 0.7 KB for a command, perhaps three times if the compiler copies it, 0.6 KB for nested texts. Too much for the default main task of many ESP32 projects; give it a task of its own |
| Flash | about 5 KB for codes and messages and 5 KB for the tables, plus code |
| Time | grows with the length of the texts. For one line at most 128 commands, each at most as long as the line. A name in `cron.deny` is compared with up to 256 names in `cron.allow` |

The texts have to be in memory as a whole.

## Reused and new

No crate was found that judges the text of crontabs in `no_std` without repeating it. Parsers for times and programs with `std` exist. Everything here is new. Manuals and permissively licensed source were read to learn the rules; no code and no text was copied. See `THIRD_PARTY_NOTICES.md` and `../../specifications/crontab-audit.md`.

## Validation

NOT_RUN. See `docs/validation.md`.
