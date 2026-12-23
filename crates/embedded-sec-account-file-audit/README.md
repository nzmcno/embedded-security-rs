# embedded-sec-account-file-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the `passwd`, `shadow` and `group` files of your own embedded Linux image before you release it, and reports accounts that are a problem: empty passwords, a second account with UID 0, password hashes that every user can read, obsolete hash schemes, members of privileged groups, and lines that programs read in different ways. You supply the content of the files as bytes. The crate opens no files and makes no network connections.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## This is not a password tool

- It takes no password, candidate or word list, and computes and compares no hashes.
- A password field is reduced to its state while its line is parsed. No type, `Debug`, `Display` or finding contains a hash, a salt or a cost parameter.
- Findings contain **no text from the files at all**, not even account names. They give the line number. So nothing leaks if a colon is missing and a hash stands where a name should be.
- **Accounts or images that share a hash are not reported.** That would need a comparison of hashes. Check by other means that devices do not share a password.

The input still contains the hashes. Do not log it or attach it to a report.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_account_file_audit::{
    audit_account_files, AccountFiles, FileInput, FileOrigin, Severity,
};

let files = AccountFiles::new(
    FileInput::Supplied(b"root:x:0:0:root:/root:/bin/sh\ntest::0:0::/:/bin/sh\n"),
    FileInput::Supplied(b"root:*:::::::\n"),
    FileInput::Supplied(b"root:x:0:\n"),
);
let report = audit_account_files::<64>(&files, FileOrigin::ReleasedImage);

assert_eq!(report.highest_severity(), Some(Severity::High));
for finding in report.iter() {
    // "[high] AFA-UID0: passwd line 2: account other than root has UID 0"
    let _ = finding;
}
```

`examples/audit_image.rs` prints a complete report.

- `FileInput::Absent` means that the image does not have the file, `NotSupplied` that you do not know its content.
- `FileOrigin::ReleasedImage` is for an image that many devices get, `SingleDevice` for one device in use. It changes only the severity of `AFA-PW-SET`.
- `Report<N>` stores the first `N` findings. Look at `dropped()`: the number of findings has no fixed limit. `highest_severity()` and `count()` include dropped ones. `visit_findings` passes on all findings without storing them.

An empty report means that none of these checks found anything. It does not mean that the accounts are safe.

## Findings

Severities are this crate's judgement. Sources are listed in [`specifications/account-file-audit.md`](../../specifications/account-file-audit.md).

### Accounts and groups

| Code | Severity | Meaning |
|---|---|---|
| `AFA-UID0` | High | An account other than `root` has UID 0 |
| `AFA-ROOT-UID` | Medium | `root` does not have UID 0 |
| `AFA-DUP-NAME` | Medium | Name occurs in an earlier line. In musl the first valid entry counts |
| `AFA-DUP-ID` | Medium (UID), Low (GID) | Another name has the same ID |
| `AFA-ID-NOT-PLAIN` | Medium | Empty, too large, or not only digits. For musl, empty and 4294967296 are both UID 0 |
| `AFA-ID-RESERVED` | Medium | 65535, 4294967294 or 4294967295 |
| `AFA-SERVICE-SHELL` | Low | UID 1 to 999 or 65534 with a login shell |
| `AFA-GROUP-MEMBER` | Medium | A privileged group has a member other than `root` |
| `AFA-GROUP-PRIMARY` | Medium | The primary group of an account is privileged |
| `AFA-GROUP-PW-EMPTY` | Low | A privileged group has an empty password |
| `AFA-NAME-EMPTY` | passwd High, others Medium | Line starts with a colon. musl reads it differently, see "How lines are read" |
| `AFA-NAME-UNUSUAL` | Low | Name has characters other than `A-Z a-z 0-9 _ . -` and a final `$` |

Privileged are GID 0, `root`, `wheel`, `sudo`, `admin`, `disk`, `kmem`, `shadow`, `staff`, `docker`, `lxd`, and groups with the same GID as one of them.

A login shell is everything except `nologin` in `/sbin`, `/usr/sbin`, `/bin` or `/usr/bin`, `false` and `sync` in `/bin` or `/usr/bin`, and `/dev/null`. An empty field means `/bin/sh`.

### Passwords

| Code | Severity | Meaning |
|---|---|---|
| `AFA-PW-EMPTY` | High; Medium if the account has no login shell and its UID is not 0 | No password is needed. Some programs refuse such logins, others do not |
| `AFA-PW-READABLE` | High; Medium for locked entries and in `group` | Hash in `passwd` or `group`, which every user can read |
| `AFA-PW-SET` | Medium for a released image, otherwise Info | The account has a usable password |
| `AFA-PW-LOCKED-REST` | Low | Locked with `!` or `*`, but text is left behind the mark, usually the old hash |
| `AFA-PW-UNRECOGNISED` | passwd High, others Medium | Unknown format, a cut hash, or a password in clear text. Every user can read `passwd` and `group` |
| `AFA-PW-BOTH-FILES` | Low | `passwd` does not say `x`, but `shadow` has an entry. Dropbear uses `passwd`, OpenSSH `shadow` |
| `AFA-NO-SHADOW-ENTRY` | Medium | `passwd` says `x`, but `shadow` has no entry |
| `AFA-NO-PASSWD-ENTRY` | Low | `shadow` entry without account |
| `AFA-SHADOW-NUMBER` | Medium | A field that should be a number is not. musl ignores the entry |
| `AFA-FORCED-CHANGE` | Info | Password has to be changed at the next login. Dropbear ignores this |
| `AFA-HASH-WEAK` | High: DES, bigcrypt, NT. Medium: BSDi DES, MD5, Sun MD5, SHA-1, bcrypt `$2x$`. Low: Argon2i, Argon2d | Scheme is obsolete or not recommended |
| `AFA-HASH-COST` | Medium or Low | See below |
| `AFA-HASH-COST-UNKNOWN` | Info | scrypt and the yescrypt family. Their parameters are not decoded. OWASP names a minimum for scrypt; check it yourself |
| `AFA-HASH-SALT` | Medium | Salt under 6 characters. NIST asks for at least 32 bits |
| `AFA-HASH-NOT-MUSL` | Info | musl 1.2.6 cannot verify the hash: a scheme it does not have, such as `$y$`, bcrypt with a cost above 19, or `rounds=` below 1000, above 9,999,999, malformed or with a leading 0 |
| `AFA-HASH-NOT-CRYPT` | Low | Argon2: neither musl 1.2.6 nor libxcrypt 4.5.2 can verify it |

Cost limits: bcrypt under 10 and Argon2 under the OWASP minimum are Medium. SHA-256, SHA-512 and SM3 crypt are Medium under 5000 rounds and Low under 100,000. The manuals say only that the default of 5000 is far too low; **100,000 is this crate's own limit**.

### Files and lines

| Code | Severity | Meaning |
|---|---|---|
| `AFA-NOT-SUPPLIED` | passwd High, shadow Medium, group Low | Checks were left out |
| `AFA-ABSENT` | passwd Medium, others Info | The image does not have the file |
| `AFA-TOO-LARGE` | High | Over 65,536 bytes or 512 lines; not evaluated |
| `AFA-NO-RECORDS` | passwd Medium, others Low | The file has no entry |
| `AFA-NO-NEWLINE` | Medium | Last line has no newline. musl cuts off the last character of the shell or group member, and does not find a shadow entry. If the line ends with a colon, it skips the entry |
| `AFA-FIELDS` | Medium | Not 7, 9 or 4 fields. The existing fields are evaluated |
| `AFA-LONG-LINE` | shadow Medium, others Low | Over 254 bytes in shadow (limit of musl), over 1024 in the others (own limit) |
| `AFA-NUL` | High | NUL byte; evaluated up to it |
| `AFA-CR` | Medium | Carriage return at the end of a line; first one of a file |
| `AFA-NIS` | Medium | Line starts with `+` or `-` |
| `AFA-COMMENTED-RECORD` | Medium | `#` before a complete entry. musl reads it as an account |
| `AFA-COMMENT`, `AFA-BLANK` | Info | First comment or blank line of a file. Comments are not evaluated and may contain old hashes |

## What to do about it

- **Remove accounts that nobody needs**, in all three files. First check that no service runs as the account and no file belongs to it.
- **A fixed password is on every device.** ETSI EN 303 645 (provision 5.1-1) and UK SI 2023/1007 (schedule 1) require passwords that are unique per device or defined by the user, except in the factory default state. The EU Cyber Resilience Act asks for a secure configuration by default and protection from unauthorised access (annex I). Whether your product meets them cannot be seen in these files.
- **Before you lock `root`, make sure that another way in works**, and try it on a test device. Otherwise you can lock yourself out of every device.
- **`*` or `!`?** Both prevent a login with a password. OpenSSH without PAM also refuses *key* logins if the field starts with `!`. Use `*` if key logins have to work.
- **Do not lock by adding `!` before a published hash.** The hash can still be read from the image. Replace the field.
- **Use a scheme that your C library supports.** On musl that is SHA-512 with a high number of rounds, or bcrypt with a cost of 10 to 19. A yescrypt hash locks the account there. Every login attempt costs this computing time, so measure it on the device.

## How lines are read

Reading follows musl 1.2.6. If a more tolerant program could see more than musl, the line is evaluated as well. The source code of **glibc, BusyBox and shadow-utils was not read**, because of its licences, and their manuals do not say how they treat comments, blank lines, missing fields and bad numbers. The findings on lines tell you where to look.

Differences from musl:

- Entries that musl skips because of a wrong field count or a bad number are evaluated, and count for `AFA-DUP-NAME`.
- A carriage return is not treated as part of the last field.
- If a line in `passwd` or `group` starts with a colon, musl takes the colon as the first character of the name, and every field moves by one. The crate sees an empty name and evaluates the fields as they stand, so `AFA-UID0` can be missing. `AFA-NAME-EMPTY` is always reported.
- If a line starts with a NUL byte, musl reads on behind it in `passwd` and `group`, and stops reading in `shadow`. The crate does not evaluate the rest of the line. `AFA-NUL` is always reported.
- `/etc/tcb/<name>/shadow`, which musl reads first, is not covered.

## Limitations

- Not checked: `gshadow`, `/etc/shells`, `sudoers`, PAM, SSH settings and `authorized_keys`, home directories, file permissions, and accounts that programs create at first start.
- Passwords that never expire are not a finding. NIST SP 800-63B-4 is against periodic changes. An expired account is not recognised as closed.
- 13 characters, of which the last 11 are letters, digits, `.` or `/`, are reported as a DES hash, even if they start with `!` or `*`: musl accepts any two characters as the salt. It can also be a password in clear text or, with other libraries, a locked entry.
- Service accounts with a UID of 1000 or above are not recognised.
- Groups other than those listed can be privileged on your system, through `sudoers` or device permissions.
- The quality of a password cannot be judged. A strong scheme does not help a weak password.

## Resource estimates (not measured)

No heap, no recursion, no tables. A stored finding takes about 20 bytes, so `Report<64>` about 1.3 KiB. Cross-file checks scan the files again; the work grows with lines × file size. Usual files have under 100 lines.

## Reused and new

No runtime dependencies. New: the analysis, the redaction by design and the findings. Compared with `uu_shadow_core`, `uu_pwck`, `pwhash`, `users`, `nix` and others; see the specification.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
