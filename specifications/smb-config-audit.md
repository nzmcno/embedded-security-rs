# Specification: embedded-sec-smb-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |

## Problem

Routers with a USB port and small storage devices share files with Samba or with ksmbd, the file server in the Linux kernel. One text decides who can read and write: `smb.conf` or `ksmbd.conf`. Its weak points are hard to see, because several settings act together:

- A share with `guest ok` is open without a password, in Samba also without `map to guest`. `read only` and `writable` contradict each other silently.
- A missing `server min protocol` is good since Samba 4.11 and bad before.
- `interfaces` alone limits nothing.
- ksmbd takes the first of two equal settings, Samba the last. ksmbd does not know `hosts allow`.

The owner of a device supplies the text and gets typed findings.

## Non-goals

- Opening files, following `include`, reading the registry, asking a server.
- Domain controllers. They are reported as not judged.
- Known vulnerabilities by version, apart from two that depend on a setting.
- File permissions, password quality, the content of shares.

## Evidence of gap

Date of all searches: 2026-12-23. crates.io API with the terms `samba`, `smb.conf`, `smbconf`, `ksmbd`, `smb-config`, `samba-config`. The last four gave no result. A search without a result is no proof that nothing exists.

| Crate | Version | What it does by its description | Missing |
|---|---|---|---|
| [pavao](https://crates.io/crates/pavao), pavao-sys, pavao-src | 0.3.1, 0.3.1, 4.24.6 | client, bindings to libsmbclient | does not read or judge a server configuration |
| [smbc](https://crates.io/crates/smbc), [smbclient-sys](https://crates.io/crates/smbclient-sys) | 0.1.0 | client bindings | the same |
| [smb](https://crates.io/crates/smb), [smb2](https://crates.io/crates/smb2), [smb1client](https://crates.io/crates/smb1client) | 0.13.0, 0.45.1, 0.1.0 | clients in Rust | the same |
| [remotefs-smb](https://crates.io/crates/remotefs-smb) | 1.2.1 | client | the same |
| [rocketsmbd](https://crates.io/crates/rocketsmbd), [gfeh-smb](https://crates.io/crates/gfeh-smb) | 1.4.0, 0.2.0 | servers of their own | the same |
| [samba](https://crates.io/crates/samba) | 0.1.7 | client for a web service, no relation to the file server | the same |

Only descriptions were read. No license was checked, since none is used.

## Sources

Read on 2026-12-23. The author read documentation only. The reviewer (reviewer-78) also read source code for facts, [SRC] and [KSRC]; nothing was copied.

| Short | What | Address |
|---|---|---|
| [MAN] | manual page smb.conf(5) of Samba 4.25.0 | https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html |
| [MAN410] | the same of 4.10.0 | https://www.samba.org/samba/docs/4.10/man-html/smb.conf.5.html |
| [REL] | release notes of 3.6.0, 4.0.0 to 4.9.0, 4.11.0 to 4.18.0, 4.21.0 to 4.25.0 | https://www.samba.org/samba/history/ |
| [BOOK] | "Using Samba", chapters 6 and 9, in the project's documentation. Old (Samba 3.0) | https://www.samba.org/samba/docs/using_samba/ch06.html |
| [PW] | smbpasswd(5), testparm(1), vfs_widelinks(8) of 4.25.0 | https://www.samba.org/samba/docs/current/man-html/ |
| [ADV] | advisories CVE-2026-4408 and CVE-2026-4480 | https://www.samba.org/samba/security/ |
| [WIKI] | Setting up Samba as a Standalone Server | https://wiki.samba.org/index.php/Setting_up_Samba_as_a_Standalone_Server |
| [KMAN] | manual page ksmbd.conf(5), branch master, compared with 3.5.7, 3.5.2 and 3.4.7 | https://github.com/cifsd-team/ksmbd-tools/blob/master/ksmbd.conf.5.in |
| [KREL] | release notes of ksmbd-tools 3.4.2 to 3.5.7, README | https://github.com/cifsd-team/ksmbd-tools/releases |
| [KERNEL] | kernel documentation of ksmbd | https://docs.kernel.org/filesystems/smb/ksmbd.html |
| [SRC] | source code of Samba 4.10.0 and 4.25.0, parts of 4.6.0 (GPL-3.0) | https://github.com/samba-team/samba |
| [KSRC] | source code of ksmbd-tools 3.4.7, 3.5.2, 3.5.3, 3.5.7 and master, and of `fs/smb/server` in Linux (GPL-2.0) | https://github.com/cifsd-team/ksmbd-tools |

## Facts used

| Topic | Samba | ksmbd |
|---|---|---|
| Comments | lines that begin with `#` or `;` [MAN]. A comment does not continue [BOOK] | from `#` or `;` to the end of the line [KMAN] |
| Continuation | `\` at the end of the line [MAN], also with blanks behind it [SRC] | none [KSRC] |
| Names of settings | letter case and all blanks are irrelevant [MAN] | letter case is irrelevant, blanks inside count [KSRC] |
| Names of sections | letter case is irrelevant, blanks count, several are one. `[global]` and `[globals]` are the same, with any blanks [SRC] | letter case is irrelevant, blanks count, also at the ends. `[globals]` is a share [KSRC] |
| Yes and no | yes/no, 1/0, true/false, any case [MAN]; also on/off [SRC] | yes, 1, true, enable; everything else is no [KSRC] |
| Quotes | ignored at both ends of a value [BOOK], but only for texts. Yes and no, numbers and fixed words are wrong with them [SRC] | belong to the value [KSRC] |
| Lists | separated by blanks, commas and semicolons [SRC] | |
| Wrong value or line | a wrong value, or a header without `]`, ends the reading; `smbd` 4.25 does not start then [SRC] | a wrong line, or a setting before the first section, makes the whole file fail [KSRC] |
| Same setting twice | the last one counts, also between `read only` and `writable` [BOOK] | the first one that is not empty; `read only` before `writable` before `writeable` before `write ok` [KMAN], reliably since 3.5.3 [KREL] |
| Same section twice | one section [SRC] | one section [KMAN] |
| Share settings in `[global]` | default for shares [MAN], but only for those that begin later [SRC] | default for all shares [KMAN], for each name alone: `read only` there counts before `writable` in the share [KSRC] |
| `hosts allow` in `[global]` | applies to all shares, whatever they say themselves [MAN]. A client has to pass the list of the share, too [SRC] | not implemented, commented out in [KMAN]; used before 3.5.0 [KSRC] |
| `hosts allow` against `hosts deny` | the allow list wins in a conflict [MAN] | |
| Entries for everybody | `ALL`; `FAIL`, and `*` and `?` as wildcards [SRC]. `0.0.0.0/0` does not fit IPv6 [SRC] | |
| SMB1 | off by default since 4.11 [REL]; before that the minimum is LANMAN1 [MAN410] | not in the kernel module [KERNEL]; minimum SMB2_10 |
| NTLMv1 | off by default since 4.5 [REL], [MAN] | |
| Signing | by default required for domain controllers only [MAN] | `auto` since 3.5.5, before `disabled` [KREL], [KMAN] |
| Guests | with `map to guest = never`, guest shares do not work for unknown users [MAN]. A client without a name gets in all the same, and `guest only` opens a share without `guest ok` [SRC] | a client with an empty name gets into a share with `guest ok` [KMAN]. No list of users is checked for it [KSRC] |
| `bind interfaces only` | needed so that `interfaces` limits the server [MAN] | passed to the kernel since 3.5.4 [KREL] |
| Links out of the share | `wide links`; switched off while unix extensions are on, unless `allow insecure wide links` [MAN] | `follow symlinks` since 3.5.4 and `allow insecure wide links` since 3.5.7 [KREL]; the tag 3.5.7 does not have it [KSRC], open |
| Encryption for one share | [MAN] | in [KMAN] of master, not in that of 3.5.7 |
| `print command` with `%J` | client text without protection before 4.22.10, 4.23.8, 4.24.3 [ADV] | |
| `check password script` with `%u` | the same versions [ADV] | |

## Public API (sketch)

```rust
pub fn audit<const FINDINGS: usize>(text: &[u8], policy: &Policy<'_>) -> Findings<FINDINGS>;

pub enum Program { Samba(Option<Version>), Ksmbd(Option<Version>) }
impl Policy<'a> {
    pub const fn new(program: Program, outside: &'a [&'a str], inside: &'a [&'a str]) -> Self;
    pub const fn with_firewall(self) -> Self;
}
```

`Finding`: `severity`, `kind`, `setting` (name from the table of the crate), `line`, `share` (line of the section), `related`, `count`.

## Input/output formats

Input: the text as bytes, the whole of it in memory. Output: codes, setting names of the crate, line numbers, counts.

## Invariants

1. No text from the input in findings, `Debug` or `Display`.
2. No panic, no recursion, no allocation.
3. What cannot be judged gives a finding.
4. An unknown version is judged like the worst known one.
5. A full list of findings is visible in `dropped`, `contains` and `highest_severity`.

## Resource limits

| Limit | Value | When reached |
|---|---|---|
| Shares with different names | 64 | `SMB-TOO-MANY-SHARES`, High; the rest is not judged |
| Findings | chosen by the caller | `dropped` |
| Walks over the text | 2, and 1 for each judged share, or 2 if it begins before a default in `[global]` (Samba) | bounded by the first limit |

## Error model

No errors. Unusable input is a finding.

## Dependencies / features

None. `proptest` for tests, `libfuzzer-sys` in the fuzz package.

## Licensing rationale

Samba is GPL-3.0, ksmbd-tools and the kernel are GPL-2.0. Only facts are used, in own words: names, defaults, effects. They come from documentation and, for the review, from reading source code. No code or text was copied.

## Threat model

The text can be damaged or hostile. A hostile text must not cause a panic, unbounded work or output of its content. Somebody who wants to hide a weak setting may use other spellings, repeated settings, synonyms, continued lines, comments or misleading characters.

## Synthetic examples

See `examples/smb.conf` and `tests/` in the package.

## Acceptance cases

1. `guest ok = yes`, `read only = no`: High, with and without `map to guest = bad user`.
2. The same with `writable` after `read only = yes`: High in Samba. In ksmbd a contradiction.
3. No `server min protocol`: nothing with 4.20, High with 4.10 and without a version.
4. `interfaces = br-lan` without `bind interfaces only`: still open outside.
5. `hosts allow` in `ksmbd.conf`: reported as without effect.
6. An `include` is never fine.
7. `raed only = yes`: unknown setting.

## Validation status

NOT_RUN.
