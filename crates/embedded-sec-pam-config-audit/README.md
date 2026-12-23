# embedded-sec-pam-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the PAM service files of your own device or firmware image. You supply the texts of `/etc/pam.d/*` or of `/etc/pam.conf`. The crate follows each stack of modules and reports ways to a "yes" on which nobody checks a password, a key or another proof. It also reports limits for failed attempts that do not work, weak hash schemes and dangerous options. It opens no files, runs nothing and never sees a password.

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
use embedded_sec_pam_config_audit::{audit, File, FindingKind, Policy, Version};

// `preauth` says yes to everybody who is not locked, and nothing refuses after it.
let login = b"auth required pam_faillock.so preauth deny=5
auth sufficient pam_unix.so
account required pam_unix.so
session required pam_unix.so
";
let other = b"auth required pam_deny.so
account required pam_deny.so
";
let files = [
    File::new("/etc/pam.d/login", login),
    File::new("/etc/pam.d/other", other),
];
let policy = Policy::new().with_version(Version::new(1, 7, 4));

// Room for 48 findings.
let findings = audit::<48>(&files, &policy);
assert_eq!(findings.contains(FindingKind::StackOpen), Some(true));
```

`examples/audit.rs` audits a sound set, which gives nothing, and one with mistakes. Worked out by hand:

```text
[medium] PAM-EMPTY-PASSWORD: file 0, line 2: auth: pam_unix: accounts with an empty password get in
[medium] PAM-HASH-WEAK: file 0, line 4: password: pam_unix: new passwords are stored with a weak hash scheme
[info] PAM-PROGRAM: file 0, line 5: session: pam_exec: module starts a program that this crate does not see
[high] PAM-PROGRAM-WRITABLE: file 0, line 5: session: pam_exec: program comes from a place where every user can write, or its path goes upwards
[high] PAM-STACK-OPEN: file 0, line 1: auth: pam_faillock: the stack says yes although every check has failed (service at file 0, line 1)
[medium] PAM-ATTEMPTS-UNCOUNTED: file 0, line 2: auth: pam_unix: a wrong password is not counted, so the account is never locked (service at file 0, line 1)
[medium] PAM-STACK-OPEN: file 0, line 3: account: pam_permit: the stack says yes although every check has failed (service at file 0, line 1)
```

## API

- `audit::<FINDINGS>(files, policy)`. File numbers in findings count from 0 in your slice, lines from 1.
- `File::new(path, text)`: `path` is the full path on the device. It decides whether a text is a service, which of two texts with one name counts, and what an `include` finds. Give all texts of the directory, also `other` and those that are only included.
- `Policy::with_version`: the version of Linux-PAM. Without it, every rule is judged for the version in which it is worst.
- `Policy::with_all_files`: the texts are all PAM files of the device. An include that is not among them does not exist then.
- `Findings::contains` answers `None` if findings were dropped and it cannot know. `highest_severity` includes dropped findings.
- `Finding::place` is the line, `Finding::service` the first line of the service whose stack was judged. Services that include the same line share a finding; `count` says how many.

## Before you change this

A wrong line can refuse everybody, also root, or let everybody in. A change works at once, without a restart, because PAM reads the files at each login.

1. **Keep a root shell open** until all tests are done. It stays usable whatever the files say. Do not use `su` or `sudo` for it later; they ask PAM again.
2. **Keep a way in that does not need PAM**, such as a serial console with a root shell, a recovery system or access to the flash. A login on the serial console uses PAM, too. Try this way before you need it.
3. Copy the whole directory to another place, not into `/etc/pam.d`.
4. **Change one file at a time.** Begin with a service that you do not need for access. Files such as `common-auth`, `system-auth` and `other` change many services at once, so take them last. On many systems a tool writes them (`pam-auth-update`, `authselect`) and replaces your changes.
5. Write the new text elsewhere on the same file system and move it into place, so that no login meets half a file. Give it the owner, the rights and the SELinux label of the old one first.
6. **Test from a second session**, for each service: the right password, a **wrong** password, a user that does not exist, an account that has expired. A test with the right password alone does not show an open stack.
7. Only then close the root shell.

A stack with a password and a limit of attempts, in which this crate finds nothing with version 1.7.4 and a sound `other`:

```text
auth     required   pam_faillock.so preauth deny=5 unlock_time=600
auth     sufficient pam_unix.so
auth     required   pam_faillock.so authfail deny=5 unlock_time=600
auth     required   pam_deny.so
account  required   pam_faillock.so
account  required   pam_unix.so
```

- **The order matters.** Without `preauth`, a locked account still gets in with the right password. Without `authfail`, nothing is counted. Without `pam_deny` at the end, `preauth` alone lets everybody in. Without the `account` line, the counter is not set back after a login.
- **A limit lets strangers lock accounts.** They only need the name. With `unlock_time=600`, the account opens again after ten minutes. With `unlock_time=0` it stays locked until somebody runs `faillock --user NAME --reset`.
- **Root is not locked** unless `even_deny_root` is set. So passwords of root can be guessed without a limit here. Forbid logins of root over the network instead; locking root can lock you out.
- **`pam_tally2` is gone since 1.5.0.** A line with it fails after an update, and `required` then refuses everybody. Change to `pam_faillock` first. Many distributions have `pam_faillock` in versions before 1.4.0, too; look for the file.
- **`pam_deny` in `other`** refuses every service without a file of its own. If `other` was open before, find out which programs relied on it.
- **A new hash scheme** counts only for passwords that are set afterwards. The C library of the device has to support it; try it with an account that you can lose.
- **An `account` stack with `pam_unix`** refuses expired accounts. Look at the dates in `/etc/shadow` first, also for root. A device without a clock that keeps its time can judge them wrongly.

## What stays out of the results

Names of users, services, files and programs, arguments, secrets and every other text of the input. Names of modules come from the crate's own table, so an unknown module is not named. `File` prints only a size.

A finding still tells how somebody gets in. Keep findings private until this is repaired.

## Findings

The severities are this crate's own. High: somebody can get in without a check, nobody can get in, or the text was not judged completely. Medium: a protection is missing, or the text does not mean what it seems to say. Low: could be better, or a detail is unclear. Info: worth knowing.

### Stacks

Only `auth` and `account` are judged as a whole. In `account`, a check is one of the dates of the account. A mistake there counts less, because `auth` has asked for a proof before.

| Code | Severity | When |
|---|---|---|
| `PAM-STACK-OPEN` | High; Medium in `account` and for login screens | the stack says yes although every check and every condition fails. The line is the one that decides. Also a module such as `pam_securetty` that usually says yes without a check |
| `PAM-STACK-CONDITION` | see below | a condition alone leads to a yes |
| `PAM-STACK-ERROR` | High; Low in `account` | an error, or a check that stays silent (`ignore_unknown_user`), leads to a yes |
| `PAM-STACK-UNKNOWN` | Medium; Low in `account` | only a module that the crate cannot judge (also `pam_exec`, `pam_script`) stands before a yes |
| `PAM-STACK-UNDECIDED` | Low | no module says yes or no after a failed check. Linux-PAM refuses then; a line with `pam_deny` makes that clear |
| `PAM-STACK-CLOSED` | High; Info if the stack only refuses | no way to a yes. Nothing for `other` if it only refuses |
| `PAM-INCLUDED-OPEN` | Low | a text in `pam.d` that others include would let somebody in alone. Linux-PAM takes it as a service if a program asks for its name. Do not add a `pam_deny` there before you have looked at every text that includes it; it can lock everybody out |
| `PAM-STACK-MISSING` | Low for `account`; Info for `auth` and `session` | no line of this type, so `other` decides |
| `PAM-CHECK-UNREACHED` | Medium | no way leads to this check or limit |
| `PAM-JUMP` | Medium | a jump goes beyond the end |
| `PAM-FIRST-PASS` | Low | `use_first_pass`, and no module before it asks for a password |

Login screens have services without a check on purpose, for the screen itself and for automatic logins: `gdm-launch-environment`, `gdm-autologin`, `lightdm-greeter`, `lightdm-autologin`, `sddm-greeter`, `sddm-autologin`. `PAM-STACK-OPEN` and `PAM-STACK-CONDITION` are at most Medium there. Look whether the automatic login is switched on.

Severity of `PAM-STACK-CONDITION` in `auth`. In `account` it is at most Low.

| Condition | Severity |
|---|---|
| the claimed name or address: `pam_succeed_if`, `pam_localuser`, `pam_listfile`, `pam_access`, `pam_rhosts`, `pam_ftp`, `pam_usertype`, `pam_sepermit` | High |
| the user who starts the program: `pam_rootok`, `use_uid` | Info for programs that users start, such as `su`; High for services that run as root for everybody, such as `sshd` and `login`; Medium if the service is not known |
| `pam_wheel trust` | Medium. High for services that run as root for everybody, because root itself can count as a member, and with `deny`, which means everybody outside of the group |
| no key set up: `nouserok` or `nullok` of `pam_u2f` and `pam_yubico` | High |
| an earlier login: `pam_timestamp` | Low |

### Files

| Code | Severity | When |
|---|---|---|
| `PAM-NO-FILE`, `PAM-UTF16` | High | no text; UTF-16 text, not judged |
| `PAM-NUL-BYTE` | High | the rest of this text is not judged |
| `PAM-LIMIT` | High | more than 64 texts, 64 KiB in a text, 64 entries in a stack, 16 texts inside each other, 64 services in `pam.conf`, or 8 MiB read for all services |
| `PAM-FILE-EMPTY` | Medium | no rules |
| `PAM-LINE-END` | High | carriage return. `pam_unix.so` with one is no module |
| `PAM-MISLEADING-CHAR` | Medium | control, invisible or text direction characters |
| `PAM-FILE-OVERRIDDEN` | Info; Medium if both lie in the same kind of directory | another text of this name counts. With Medium, the crate took the one that was given first and cannot know whether the device does |
| `PAM-FILE-NAME` | Medium | capital letters. Not judged as a service |
| `PAM-FILE-PLACE` | Medium | not in a directory `pam.d`. Judged all the same |
| `PAM-FILE-VENDOR` | Low | `/usr/lib/pam.d` before 1.2.0; another directory that the build chooses |
| `PAM-CONF-IGNORED` | Medium | `pam.conf` next to `pam.d`. Not judged |
| `PAM-OTHER-MISSING` | Medium; Low with `with_all_files` | no text for `other`. Linux-PAM refuses then, but the file may only not have been given |

### Lines

| Code | Severity | When |
|---|---|---|
| `PAM-LINE-OPEN` | High | the text ends after a backslash |
| `PAM-LINE-JOINED`, `PAM-LINE-LONG` | High | blank line or comment after a backslash; a rule with its comment, or a line with a comment alone, of 1024 bytes or more. Both only before 1.6.0. These versions join the next line, or read the end of a long line as a rule of its own, even if it is a comment. The crate does not judge what they read |
| `PAM-BRACKET` | High | a bracket has no end |
| `PAM-TYPE`, `PAM-CONTROL`, `PAM-MODULE-MISSING` | High | word missing or unknown. The line can only fail |
| `PAM-INCLUDE` | High | the included text was not given or could not be judged |
| `PAM-INCLUDE-CYCLE` | High | a file includes itself |
| `PAM-INCLUDE-DEBIAN` | Low | `@include`, once per text with the number of lines |

### Modules and options

| Code | Severity | When |
|---|---|---|
| `PAM-MODULE-UNKNOWN` | Low | not in the crate's table |
| `PAM-MODULE-REMOVED` | Medium | `pam_cracklib`, `pam_tally`, `pam_tally2` since 1.5.0, `pam_rhosts_auth` since 0.99.10 |
| `PAM-MODULE-VERSION` | Low | newer than the version: `pam_faillock`, `pam_usertype`, `pam_setquota` (1.4.0), `pam_canonicalize_user` (1.6.0) |
| `PAM-MODULE-STACK` | Medium | the module does not offer this type |
| `PAM-MODULE-NAME` | Medium | the name does not end in `.so` |
| `PAM-MODULE-PATH` | Medium | not in a directory `security` of the system |
| `PAM-MODULE-WRITABLE`, `PAM-PROGRAM-WRITABLE` | High | in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user` or a similar place, or a path with `..` |
| `PAM-EMPTY-PASSWORD` | Medium | `nullok`, `nullok_secure`. `embedded-sec-account-file-audit` finds the accounts |
| `PAM-FACTOR-OPTIONAL`, `PAM-FACTOR-OFF` | Medium | `nouserok`, `nullok`; `alwaysok` |
| `PAM-EXPIRY-IGNORED` | Low | `broken_shadow`, `no_pass_expiry` |
| `PAM-LIST-ERROR` | Medium; Low with `sense=deny` and for `pam_tally` | `onerr=succeed`, `errok`, `errsucceed` |
| `PAM-ENV-USER` | Medium | `user_readenv` on; on by default before 1.4.0 |
| `PAM-PROGRAM` | Info | `pam_exec`, `pam_script` |
| `PAM-PROGRAM-PATH` | Medium | no program, or no full path |
| `PAM-PROGRAM-PASSWORD` | Medium | `expose_authtok` in `auth` or `password` |
| `PAM-LOG-SECRETS` | Medium | `pam_userdb` with `debug` or `dump`, `pam_tty_audit` with `log_passwd` |
| `PAM-LOG-DEBUG` | Low | `debug` or `audit` for a module that checks a proof |
| `PAM-SECRET` | Medium | an argument such as `passwd=`, `bindpw=`, `key=`, or `secret=` without a path |

### Limits for attempts

| Code | Severity | When |
|---|---|---|
| `PAM-ATTEMPTS-UNLIMITED` | Medium; Info if only a server checks the password | no `pam_faillock` or `pam_tally` |
| `PAM-ATTEMPTS-SKIPPED` | Medium | a locked account gets in with the right password |
| `PAM-ATTEMPTS-UNCOUNTED` | Medium | the stack can end after a wrong password without counting it |
| `PAM-ATTEMPTS-OFF` | Medium | `deny=0`, `fail_interval=0`, `deny` above 65535 (kept in 16 bits), `pam_tally` without `deny` |
| `PAM-ATTEMPTS-MANY` | Low | `deny` above 100, the limit of NIST SP 800-63B-4, section 3.2.2 |
| `PAM-ATTEMPTS-VALUE` | Low | no number, or a time above 604800 seconds for `pam_faillock`, which keeps the earlier value then. `pam_tally` refuses everybody |
| `PAM-ATTEMPTS-FILE` | Info | no `deny` in the line. `faillock.conf` or the default 3 counts |
| `PAM-ATTEMPTS-DIR` | Medium | counters or settings in a place where every user can write |
| `PAM-ATTEMPTS-LOCKOUT` | Low | locked without an end, or `even_deny_root`; for `pam_tally`, also `root_unlock_time` |

### Hash schemes of `pam_unix`

As in `embedded-sec-account-file-audit`, except for `yescrypt`.

| Code | Severity | When |
|---|---|---|
| `PAM-HASH-WEAK` | High for `bigcrypt`; Medium for `md5` | |
| `PAM-HASH-ROUNDS` | Medium: bcrypt below 10, SHA-2 below 5000. Low: SHA-2 below 100,000, `yescrypt` below 5 | `rounds=`, or the default of 5 for bcrypt and 5000 for SHA-2 |
| `PAM-HASH-UNSET` | Medium; Low since 1.7.3 | no scheme in the line. Without an entry in `login.defs`, old versions use DES |
| `PAM-HASH-REMEMBER` | Low | `remember=` keeps old passwords as MD5 |
| `PAM-OPTION-VERSION` | Medium | `yescrypt`, `gost_yescrypt` before 1.4.0, `bcrypt` before 1.7.4. Older versions ignore the word |

## Resource use

Estimates by hand for a 32-bit target, not measured: about 14 KiB of stack, with `pam.conf` about 16 KiB, plus 40 bytes for each finding that you make room for. Most of it is the list of 64 entries of one stack (96 bytes each), which can exist twice for a moment. No heap, no recursion. The input is not copied.

## Limitations

- **Modules are judged by their names.** What is in the file `pam_unix.so` of your device, and what a module really does, is not known. Some modules are classed from general knowledge only; `docs/design.md` names them.
- **Files that modules read are not seen**: `faillock.conf`, `access.conf`, `login.defs`, `shadow`, lists for `pam_listfile`, databases, settings of `sssd` and LDAP.
- **Arguments that the crate does not know give no finding.** A misspelled option is not noticed. Modules usually ignore it and write to the log.
- **Programs without PAM are not affected by any of this.** BusyBox has PAM only as a build option, and Dropbear, too. On many small devices `login`, `su` or the SSH server read `/etc/shadow` themselves. Look at the libraries of the program (`libpam`).
- **What a program does with the answer is not known.** `sshd` with a key does not ask the `auth` stack at all.
- **Which checks you need is not judged.** A stack that takes a password *or* a key is as good as the weaker one.
- **The tests in `pam_succeed_if` are not evaluated.** A condition that nobody can meet is reported like any other.
- **Limits of attempts**: `local_users_only` of `pam_faillock` takes other users out of the limit; that is not reported. The limit of a server is not seen. A line with `reset` can make the crate assume more ways than there are.
- **Lines that were not given** can do anything, and `PAM-INCLUDE` says so. A jump over them is followed as if they were one line when the crate looks for `PAM-STACK-OPEN`.
- **Versions**: distributions carry changes to older versions, and options of the build change directories and defaults. The rules are those of the releases of Linux-PAM.
- **OpenPAM** (FreeBSD, NetBSD, macOS) has other rules, for example the word `binding`, no `substack` and no brackets. Its files are not judged correctly.
- The `password` and `session` stacks are not judged as a whole, only their lines.
- Known vulnerabilities of single versions are not listed.

## Reused and new

Rules of the formats, names of modules and options come from the documentation and source of Linux-PAM and of other modules; see `THIRD_PARTY_NOTICES.md`. No code and no text was copied. The code is new. There are no runtime dependencies.
