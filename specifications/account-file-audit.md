# Specification: embedded-sec-account-file-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-48 |

## Problem

An embedded Linux image carries `/etc/passwd`, `/etc/shadow` and `/etc/group`. A test
account, an empty password or a second account with UID 0 that is left in them is then
on every device of the product. This package reads the three files, supplied as bytes by
the manufacturer or the owner of the device, and reports such problems as typed findings
with file and line number.

## Non-goals

- Anything that helps to find a password: no password, candidate or word list as input,
  no hashing, no comparison of hashes, no output of hashes, salts or cost parameters.
- **Equal hashes are not reported**, neither between two accounts nor between two
  images. That needs a comparison of hashes. This is a deliberate gap.
- Cost thresholds are constants, not settings. With a configurable threshold a caller
  could find out the exact cost by trying values.
- Reading a file system, file permissions, `/etc/shells`, `gshadow`, `sudoers`, PAM,
  `nsswitch.conf`, SSH settings, `authorized_keys`.
- Changing or repairing the files.

## Evidence of gap

Checked 2026-12-23. crates.io API queries: `passwd`, `shadow`, `shadow passwd`,
`etc passwd`, `unix users`, `linux account`, `firmware audit`, `crypt3`, `pwhash`,
`uu_shadow_core`, `getpwent`, `password file`, `group file linux`, `nss`,
`account audit`, `firmware security scan`. The sources named below were read in part, not
built. Negative search results are not proof of absence.

| Crate | Version | License (manifest) | no_std | What it does | Missing |
|---|---|---|---|---|---|
| [`uu_shadow_core`](https://crates.io/crates/uu_shadow_core) | 0.6.0 | MIT | no | Parsers and writers for passwd, shadow, group, gshadow | `std`, `libc`, `rustix`, `clap`; Rust 1.94; the hash is a public `String` and is in the derived `Debug` (`src/shadow.rs`); reading stops at the first malformed line; error text quotes input; no findings |
| [`uu_pwck`](https://crates.io/crates/uu_pwck) | 0.6.0 | MIT | no | `pwck`: field count, duplicate names, missing partners, missing group, home, shell | Command-line program with text output; no hash schemes, UID 0, duplicate UID, privileged groups or empty shadow passwords |
| [`passwd-rs`](https://crates.io/crates/passwd-rs) | 0.2.0 | MIT | no | libc lookups on the running system | Returns the hash as `String`; reads `!` as "no password"; not for supplied files |
| [`etc-passwd`](https://crates.io/crates/etc-passwd) | 0.2.2 | MIT OR Apache-2.0 | no | libc lookups | Running system only |
| [`users`](https://crates.io/crates/users), [`uzers`](https://crates.io/crates/uzers), [`pwd-grp`](https://crates.io/crates/pwd-grp), [`nix`](https://crates.io/crates/nix) | 0.11.0, 0.12.2, 1.0.2, 0.31.1 | MIT | no | libc lookups | Running system only (judged by description and crate root) |
| [`pwhash`](https://crates.io/crates/pwhash) | 1.0.0 | MIT | no | Computes and verifies crypt hashes | Out of scope by the hard limit |
| [`android-doctor`](https://crates.io/crates/android-doctor) | 0.5.1 | MIT | no | Android image audit | A text search found the file names only in a test |

Decision: **CREATE**. No crate found reads supplied files without `std`, keeps the hash
out of its types and reports security findings.

## Sources

Read on 2026-12-23. "Manual" means the documentation only.

| Source | Used for |
|---|---|
| musl 1.2.6 (MIT), `src/passwd/{getpwent_a,getpw_a,getspnam,getspnam_r,getgrent_a,getgrouplist}.c`, `src/crypt/crypt_{r,sha256,sha512,md5,blowfish,des}.c`, `src/legacy/getusershell.c` | Reading rules, supported schemes |
| Dropbear 2025.88 (MIT style), `src/common-session.c`, `src/svr-auth.c`, `src/svr-authpasswd.c` | `x`, empty password, shell |
| OpenSSH 10.6p2 (BSD style), `auth.c`, `auth-passwd.c`, `platform.c`, `configure.ac`; manuals `sshd(8)`, `sshd_config(5)` | Locked accounts, shadow lookup |
| Manuals: man-pages 6.20 `passwd(5)`, `group(5)`, `nsswitch.conf(5)`, `crypt(3)`; shadow-utils 4.19.0 `passwd(5)`, `shadow(5)`, `newgrp(1)`, `login.defs(5)`; Linux-PAM `pam_unix(8)` | Meaning of the fields |
| libxcrypt 4.5.2 manual `crypt(5)` | Hash formats and their rating |
| BusyBox documentation page `BusyBox.html` | `CONFIG_USE_BB_PWD_GRP` |
| [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), commit fe6d2b9 | Minimum cost of bcrypt and Argon2 |
| [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), section 3.1.1.2 | Salt of at least 32 bits, cost factor, no periodic change |
| [ETSI EN 303 645 V3.1.3](https://www.etsi.org/deliver/etsi_en/303600_303699/303645/03.01.03_60/en_303645v030103p.pdf), provisions 5.1-1 and 5.1-2 | No universal default passwords |
| [UK SI 2023/1007](https://www.legislation.gov.uk/uksi/2023/1007/schedule/1/made), schedule 1, paragraph 1 | Same, binding in the UK |
| [Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj), annex I part I (2)(b) and (d), article 71 | Secure by default configuration, access control; applies from 11 December 2027 |
| [Debian policy 9.2.2](https://www.debian.org/doc/debian-policy/ch-opersys.html), [Debian SystemGroups](https://wiki.debian.org/SystemGroups), [Docker post-install](https://docs.docker.com/engine/install/linux-postinstall/), [LXD security](https://documentation.ubuntu.com/lxd/latest/explanation/security/) | UID ranges, privileged groups |

The source code of glibc, BusyBox and shadow-utils was **not** read, because of its
licences. Their manuals do not say how comment lines, blank lines, missing fields or bad
numbers are treated. Where this matters, the crate reports the line and does not guess.

## How the files are read

The base is musl 1.2.6, because its source could be read and it is common on small
systems. Where a more tolerant reader could see more than musl, the line is evaluated as
the tolerant reader might see it.

| Input | musl | This crate |
|---|---|---|
| Line with too few fields | passwd and group: skipped. shadow: entry rejected, a later entry of that name counts | `FieldCount`; the fields that exist are evaluated |
| Too many fields | passwd: the rest belongs to the shell. group: to the member list. shadow: entry rejected | `FieldCount`; evaluated |
| Line starting with `#` | An account whose name starts with `#`, if the fields fit | Plain text: `Comment`. If the third field could be a number: `CommentedRecord`, evaluated as an account |
| Blank line | Skipped | `BlankLine` |
| Line starting with `+` or `-` | An account of that name; `+::::::` has UID 0 and an empty password | `NisEntry`, evaluated as an account. With the glibc service `compat` it imports or excludes NIS accounts |
| Leading space | Belongs to the name | Same, `NameUnusual` |
| Empty UID or GID | 0 | `IdNotPlain`, evaluated as 0 |
| UID above 4294967295 | Remainder modulo 2^32, so 4294967296 is 0 | `IdNotPlain`, evaluated as the remainder |
| `-1`, `+0`, ` 0`, `0x0`, `00` | `00` is 0, the others make the line invalid | `IdNotPlain`, evaluated as a `strtoul`-like reader would, reading as far as there are digits |
| Shadow number that is not digits, such as `-1` | Entry rejected | `ShadowNumberInvalid` |
| Shadow line over 255 bytes with its newline | `getspnam` fails with `ERANGE` | `LongLine` |
| Carriage return before the newline | Part of the shell or member name; shadow entry rejected | `CarriageReturn` once per file; evaluated without it |
| NUL byte | The string ends there. At the start of a line: passwd and group are read on behind it, with an empty name; shadow is not read any further. Elsewhere in shadow, the next line can be skipped too | `NulByte` (High); evaluated up to it |
| Line starting with `:` | passwd and group: the colon is the first character of the name, and every field moves by one, because the search for the separator starts at the second character. shadow: never found | `NameEmpty`, High in passwd; the fields are evaluated as they stand, so UID 0 can be missed |
| No newline at the end | passwd and group: **the last character is cut off**; if it is a colon, the entry is skipped. shadow: the entry is not found | `NoFinalNewline`; evaluated as written |
| Same name twice | First valid entry counts | `DuplicateName` with the line of the first; both evaluated |

## Password field

Reduced to one of these states while the line is parsed; the text is not kept.

| State | Fields |
|---|---|
| Empty | nothing |
| Elsewhere | `x` in passwd and group (exactly that) |
| Closed | `*`, `!`, `!!`, any other run of `!` and `*`, `!x`, `NP`, `*LK*`; `*NP*` in shadow |
| Locked with a remainder | any other text after `!` or `*`, unless it can be a DES hash |
| Hash | a scheme below, complete and of the right length |
| Unrecognised | everything else, including `x` in shadow, `*NP*` in passwd and group (NIS+ according to `passwd(5)`), a cut hash, a password in clear text |

`crypt(5)` says that a hash never contains `!` or `*`. **For DES in musl this is not
true**: `crypt_des.c` accepts any two characters except NUL, newline and colon as the salt
and copies them to the result. A field such as `!z` and 11 characters of hash looks locked,
but can let a user in: Dropbear only compares the result of `crypt()`, and OpenSSH without
PAM refuses `!`, but not `*`. So 13 characters whose last 11 are in `[./0-9A-Za-z]` are a DES hash,
whatever the first two are (except `_` in front, which selects BSDi DES).

| Scheme | Format | Rating | Basis |
|---|---|---|---|
| DES, bigcrypt, NT | 13 characters; 24, 35, … 178; `$3$$` | High | `crypt(5)`: any passphrase, or almost any, can be found (DES, NT); "may be even easier" (bigcrypt) |
| BSDi DES, MD5, SunMD5, SHA-1 | `_`, `$1$`, `$md5`, `$sha1$` | Medium | `crypt(5)`: not for new hashes. Severity is this crate's |
| bcrypt `$2x$` | | Medium | musl source: emulates a sign extension bug. Severity is this crate's |
| bcrypt `$2a$`, `$2b$`, `$2y$` | | Medium if cost < 10 | OWASP minimum 10 |
| SHA-256, SHA-512, SM3 crypt | `$5$`, `$6$`, `$sm3$` | Medium below 5000 rounds; Low from 5000 to 99,999 | `crypt(5)`: the default of 5000 is too low; `login.defs(5)`: "orders of magnitude". **100,000 is this crate's own limit** |
| scrypt, yescrypt, gost-yescrypt, sm3-yescrypt | `$7$`, `$y$`, `$gy$`, `$sm3y$` | none; cost reported as not evaluated | `crypt(5)` gives no minimum. OWASP gives one for scrypt (such as N=2^17, r=8, p=1), but the parameters are not decoded |
| Argon2id | `$argon2id$` | Medium below the OWASP minimum | m=47104 t=1, 19456 t=2, 12288 t=3, 9216 t=4, 7168 t=5 |
| Argon2i, Argon2d | | Low, and the cost rule; Argon2i needs t≥3 | OWASP: use Argon2id |

Salt below 6 characters (36 bits): Medium. NIST asks for at least 32 bits, and 5
characters hold 30. Not applied to schemes that fix the salt length.

musl has no code for `$7$`, `$y$`, `$gy$`, `$sm3$`, `$sm3y$`, `$3$`, `$md5`, `$sha1$` and
bigcrypt. It refuses `$5$` and `$6$` with more than 9,999,999 rounds or a malformed
`rounds=`, and bcrypt with a cost above 19. It writes fewer than 1000 rounds and leading
zeros differently, so such a hash never matches. Argon2 is supported neither by
musl nor by libxcrypt 4.5.2. A password in such a format locks the account. Both are
reported.

## Public API (sketch)

```rust
pub enum FileInput<'a> { Supplied(&'a [u8]), Absent, NotSupplied }
pub struct AccountFiles<'a> { pub passwd, pub shadow, pub group: FileInput<'a> }
pub enum FileOrigin { ReleasedImage, SingleDevice }
pub fn audit_account_files<const N: usize>(&AccountFiles, FileOrigin) -> Report<N>;
pub fn visit_findings(&AccountFiles, FileOrigin, impl FnMut(Finding));
pub struct Finding { severity, kind: FindingKind, file: AccountFile, line: Option<u32> }
```

No finding contains text from the files, not even the account name. So the promise about
secrets also holds if a colon is missing and a hash stands in the place of a name.

## Findings and severities

The list with codes is in the package README. Severities are this crate's judgement unless
the tables above name a source. Reasons for the less obvious ones:

- **Password set** is Medium for a released image. Provision 5.1-1 and the UK
  schedule require passwords that are unique per device or defined by the user, **in any
  state other than the factory default**. A password that the user must replace before
  use can therefore be acceptable; the files cannot show this. For a single device it is
  Info.
- **Unrecognised password** is High in passwd: every user can read it, and it may be in
  clear text. In shadow and group it is Medium.
- **Empty password** is High if the shell permits a login, if the UID is 0 or if the
  account is unknown, otherwise Medium. Programs may refuse it: `pam_unix` without
  `nullok`, OpenSSH by default, Dropbear unless it runs with `-B`. A console login may not.
- **Both files hold a password field**: Dropbear reads shadow only if passwd has
  `x`; OpenSSH prefers the shadow entry.
- **Forced change** (third shadow field 0) is Info: Dropbear does not read the field.
- **Privileged groups**: GID 0, `root`, `wheel`, `sudo`, `admin`, `disk`, `kmem`, `shadow`,
  `staff`, `docker`, `lxd`, and any group with the same GID as one of them. Sources: the
  Debian, Docker and LXD pages; `admin` and `wheel` by convention.
- **Service accounts**: UID 1 to 999 (Debian policy) and 65534.
- **Password never expires**: deliberately no finding. NIST SP 800-63B-4 section 3.1.1.2
  is against periodic changes.

## Invariants

- No panic on any input. Every loop is bounded by the input length.
- No public type holds or prints input text. `FileInput` prints only the length.
- A line that is neither blank nor a plain comment is always evaluated.
- Dropped findings are counted and still count for the highest severity.
- A file that was not supplied or is too large gives a finding, and nothing is said about
  missing partners in it.

## Resource limits

64 KiB and 512 lines per file; larger files are not evaluated (`TooLarge`, High). No
tables: cross-file checks scan the slices again. Work grows with lines × file size, in
the worst case some hundred million byte steps; a usual image has 20 to 40 lines.

## Error model

The audit cannot fail. Everything that cannot be read is a finding.

## Dependencies / features

None at run time. `alloc` and `std` are reserved. Dev: `proptest`. Fuzz: `libfuzzer-sys`.

## Licensing rationale

Independent implementation. musl, Dropbear and OpenSSH were read for behaviour, nothing
was copied. Standards and manuals are cited and paraphrased.

## Threat model

- Hostile file: bounded work, checked access.
- Leak through reports: excluded by the types.
- Spellings that avoid a finding: see "How the files are read".
- Out of scope: an attacker who reads process memory; the caller's copy of the files.

## Synthetic examples

All hashes in tests, documentation and examples are one repeated character. For most
schemes `z` in the last place cannot occur in real output, because the last character
carries fewer than 6 bits.

## Acceptance cases

1. Usual image (`root` with `*`, service accounts with `/bin/false`): no finding above Info.
2. Each finding present and absent, with severity and line.
3. Each spelling of UID 0: `0`, `00`, empty, `4294967296`, `+0`, `-0`, ` 0`, `0x0`.
4. Output is the same for two files that differ only in the characters of a hash.
5. Limits at the boundary: 512 and 513 lines, 65,536 and 65,537 bytes, 255 and 256 bytes.

## Validation status

NOT_RUN.
