# Specification: embedded-sec-pam-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-88 |

## Problem

On most Linux systems, PAM decides who may log in. Each service has a list of modules,
and each line says what the result of its module does to the rest of the list. One line
can let everybody in: `pam_permit` in the wrong place, a jump past the password check, or
a harmless module that says "yes" while the real check is only `sufficient`. The owner
supplies the texts of `/etc/pam.d/*` or `/etc/pam.conf` and gets typed findings with
stable codes, severities, a file index and line numbers.

## Non-goals

- File access, logins, passwords. Nothing is run and no password is seen or tested.
- Judging what a module does inside, or the files that it reads.
- OpenPAM and other implementations. Their rules differ; see below.
- The `password` stack as a whole (quality of new passwords). Only hash schemes and
  dangerous options are looked at there.
- Deciding which of several checks are needed. A stack that accepts a password **or** a
  key is as good as its weaker one; this crate does not say which one that is.
- Known vulnerabilities of single versions.
- Returning names of users, groups, services, files or other text of the input.

## Evidence of gap

Checked 2026-12-23. crates.io API queries: `pam.d`, `pam config`, `pam parser`,
`pam audit`, `pam_unix`, `linux-pam`, `pam service file`, `pluggable authentication`,
`faillock`, `pam stack`, `pam lint`, `hardening audit linux`, `openpam`, `authselect`.
GitHub repository search: `pam.d parser`, `pam config audit`, `pam stack analyzer`,
`pam.d linter`, `pam configuration language:rust`. Nothing was built. Negative search
results are not proof of absence.

| Project | What it does | Missing |
|---|---|---|
| [`sootmark-persistence`](https://crates.io/crates/sootmark-persistence) 0.4.1, MIT OR Apache-2.0, [source](https://github.com/Sootmark/persistence) (`src/pam.rs` and parts of `src/flags.rs` read) | splits lines of `pam.d` and `pam.conf` into type, control, module, arguments; flags `pam_exec`, `auth sufficient pam_permit.so` and modules in unusual directories | uses `String` and `Vec`, not `no_std`; looks at single lines; follows no include; does not evaluate control lists or a stack |
| [`pledgeshield`](https://crates.io/crates/pledgeshield) 0.0.2, MIT (matching lines of `src/harden/pam.rs` seen) | host tool, reads fixed files in `/etc/pam.d` itself and searches them for words | no parser, no stack, not a library for supplied text |
| [`u2secure`](https://crates.io/crates/u2secure) 0.7.0, MIT OR Apache-2.0 (readme) | host hardening | says that it does not verify PAM |
| [`etcdump`](https://github.com/jupyterj0nes/etcdump), AGPL-3.0 (readme only) | forensic listing, flags `pam_exec`, `sufficient pam_permit` and odd module places | copyleft, a program, single lines |
| [`pam_tester`](https://github.com/kanidm/pam_tester), MPL-2.0 (readme only) | asks PAM on a running system | needs the system, reads no text |
| `pam`, `pam-client`, `pam-sys`, `libpam-sys`, `nonstick`, `pam-bindings` and similar (descriptions) | bindings to `libpam` | do not read service files |

No crate was found that follows a whole stack and says whether it can be passed without
a check. In this repository, `account-file-audit` judges `passwd` and `shadow` and names
PAM as unchecked, and `sshd-config-audit` judges `sshd_config`.

Decision: **CREATE**.

## Sources

Linux-PAM is under a licence in the style of BSD-3-Clause **or** the GPL, by choice of the
user. OpenPAM is under BSD-3-Clause. Both were read to learn the rules. No code, no table
and no text was copied.

- **[SRC]** <https://github.com/linux-pam/linux-pam>, tag `v1.7.4`, commit
  `a9eba8dc365abcf52e747240a67c280cf7050bfd`: `libpam/pam_handlers.c`,
  `libpam/pam_dispatch.c`, `libpam/pam_misc.c`, `libpam/pam_tokens.h`,
  `libpam_internal/pam_line.c`, and modules (list in `THIRD_PARTY_NOTICES.md`). Single
  files of 1.1.8, 1.2.0, 1.3.1, 1.4.0, 1.5.3, 1.6.1 and 1.7.2 for comparison.
- **[MAN]** `pam.conf(5)`, `pam.d(5)` and the manual pages of the modules, from the same
  tag. `pam_tally2(8)` and others from 1.3.1.
- **[NEWS]** the file `NEWS` of the same tag, 0.99 to 1.7.4.
- **[DEB]** patches of Debian, <https://salsa.debian.org/vorlon/pam>, `debian/patches`.
- **[OPENPAM]** `openpam_dispatch.c`, `pam.conf(5)` and `HISTORY` in `contrib/openpam` of
  <https://github.com/freebsd/freebsd-src>.
- Manual pages or readmes of modules that are not part of Linux-PAM: `pam_sss`,
  `pam_krb5`, `pam_ldap`, `pam_winbind`, `pam_cap`, `pam_fprintd`, `pam_pwquality`,
  `pam_systemd_home`, `pam_google_authenticator`, `pam_u2f`, `pam_yubico`. **All other
  modules of this kind in the table are less sure**: `docs/design.md` of the package says
  which are classed by summaries of documentation and which from general knowledge.

## How Linux-PAM reads the text

| Topic | Rule | Source | This crate |
|---|---|---|---|
| Files | `/etc/pam.d/NAME`, then `/usr/lib/pam.d/NAME` (since 1.2.0), then a vendor directory that is set at build time (since 1.4.0). The first one counts | [SRC], [NEWS] | the same, by the paths of the texts |
| `/etc/pam.conf` | read only if none of these directories exists, unless built otherwise. Each line starts with the name of the service | [SRC], [MAN] | the same; next to `pam.d` it gives a finding and is not judged |
| Name of a service | is made lower case, so a file with capital letters is never used as a service | [SRC], [MAN] | finding |
| `other` | used for each type (auth, account, …) for which the service has no line. Without it, access is refused | [SRC], [MAN] | the same; missing: finding |
| Blanks | space and tab. A carriage return is part of the word | [SRC] | the same, and a finding |
| Comment | `#` anywhere, also in brackets, to the end of the line | [SRC] | the same |
| Continuation | a backslash as last character other than a blank, if the line has no `#` | [SRC] | the same |
| Blank line or comment after a continuation | since 1.6.0 the rule ends there; before, the next line is joined | [SRC] 1.7.4, 1.5.3 | as since 1.6.0, and a finding unless the version is newer |
| End of the file after a continuation | the whole service is refused | [SRC] | finding, not judged |
| Long lines | up to 1.5.3 a line of 1024 bytes or more is split, and the rest is read as a rule of its own, also the rest of a comment. A continued rule has the same limit in total | [SRC] 1.5.3, 1.3.1 | finding unless the version is newer |
| `[…]` | one word, up to the first `]`; `\]` stands for `]`. Works for every field. Without an end, it runs to the end of the rule | [SRC], [MAN] | the same, and a finding |
| Type | letter case does not matter. A leading `-` only stops a message in the log if the module is missing | [SRC], [MAN] | the same |
| Unknown or missing type | the line goes to `auth` (or to the type that is being included) and always fails. `optional` or `sufficient` ignore that failure | [SRC] | the same, and a finding |
| Simple control words | letter case does not matter | [SRC] | the same |
| Any other control word | read as a list `value=action`, also without brackets. Names in lower case only. One mistake makes **every** result a failure | [SRC] | the same, and a finding |
| `default` | sets only values that are not set yet; a later value replaces an earlier one; what stays unset is a failure | [SRC] | the same |
| `include`, `substack` | only lines of the same type are taken. At most 15 files deep. A missing file becomes a line that always fails | [SRC] | the same; text not supplied: finding |
| `@include NAME` | only in Debian and systems made from it: takes all types. Elsewhere it is an unknown type, and nobody can log in | [DEB], [SRC] | followed, and a finding |

## What the result of a stack is

A stack has a state: undecided, yes, "yes, but" (a module gave a result that is no
success although it was marked `ok`), or no.

| Action | Effect | Source |
|---|---|---|
| `ignore` | none | [SRC] |
| `ok` | undecided or yes: the result of this module becomes the state. No stays no | [SRC] |
| `done` | as `ok`, and the stack ends here, **unless the state is no** | [SRC] |
| `bad` | the state becomes no, for good | [SRC] |
| `die` | as `bad`, and the stack ends here | [SRC] |
| `reset` | back to the state at the start of this substack or stack | [SRC] |
| number | so many entries are skipped; a substack counts as one. Too many: the state becomes no | [SRC] |

- `required` is `ok` for success and `bad` for errors, `requisite` has `die` instead,
  `sufficient` has `done` for success and ignores errors, `optional` has `ok` and ignores
  errors.
- At the end, only "yes" lets somebody in. **Undecided is refused** by Linux-PAM.
- After a failed `required`, a successful `sufficient` neither ends the stack nor helps.
- `include` puts the lines into the stack as if they stood there: `done` and `die` end
  everything. In a `substack` they end only the substack, but a "no" stays.
- An unknown module, or one that cannot be loaded, returns `module_unknown`: an error.

### Facts that decide the findings

| Topic | Fact | Source |
|---|---|---|
| `pam_faillock preauth` | returns **success** if the account is not locked. With `required` before a `sufficient` check and nothing after it, everybody gets in | [SRC], [MAN] |
| `pam_securetty`, `pam_shells`, `pam_echo` | return success although they check no proof. `pam_securetty` and `pam_shells` also offer `account` | [SRC], [MAN] |
| `pam_issue` | can return success | [MAN] |
| `pam_env`, `pam_faildelay`, `pam_warn`, `pam_group`, `pam_nologin` | return `ignore` in `auth` | [SRC], [MAN] |
| `pam_faillock authfail` | counts the failure and returns `ignore`, or a refusal if the account is locked already. It usually stands behind the check, so a lock acts through `preauth` or `authsucc`; the account phase only resets | [SRC], [MAN] |
| `pam_faillock` values | `deny=0` switches it off; the number is read as 16 bits, with a sign if there is one; a value that is no number, or a time above 604800 seconds, is dropped; `never` works for `unlock_time` and `root_unlock_time` only | [SRC], [MAN] |
| `pam_rootok` | success if the program runs for real user 0, which daemons always do | [MAN] |
| `pam_wheel` | without `trust` never success, only `ignore` or a refusal; `trust` gives members access without a password; `deny trust` everybody else | [SRC] |
| `pam_unix nullok_secure` | the same as `nullok` upstream and, since 1.4.0, in Debian. Before, Debian limited it to safe terminals | [SRC], [DEB] |
| `pam_unix` options | are compared by their beginning; the last hash scheme counts; without one, `ENCRYPT_METHOD` of `login.defs`, else DES before 1.7.3 and SHA-512 since | [SRC], [NEWS] |
| `pam_unix rounds=` | bcrypt 5 unless set; for SHA-256 and SHA-512, values below 1000 are dropped | [SRC] |
| `pam_unix remember=` | keeps old passwords as MD5 hashes | [SRC] |
| `pam_env user_readenv` | off by default since 1.4.0, on before | [NEWS] |
| `pam_u2f nouserok` | success for users without a key before 1.3.1, `ignore` since | release notes of pam-u2f |
| Removed | `pam_rhosts_auth` in 0.99.10.0; `pam_cracklib`, `pam_tally`, `pam_tally2` in 1.5.0 | [NEWS] |
| New | `pam_faillock`, `pam_usertype`, `pam_setquota` in 1.4.0; `pam_canonicalize_user` in 1.6.0. Distributions had `pam_faillock` earlier | [NEWS] |

### OpenPAM

It has the word `binding`, no brackets and no `substack`, other directories, quotes as in
a shell, and it wants at least one success. The crate does not judge its files. A file for
OpenPAM with `binding` gives `PAM-CONTROL`, since Linux-PAM does not know the word.

## Public API (sketch)

```rust,ignore
pub fn audit<const FINDINGS: usize>(files: &[File<'_>], policy: &Policy) -> Findings<FINDINGS>;

File::new(path: &str, text: &[u8])        // full path on the device
Policy::new()
    .with_version(Version::new(1, 7, 4))  // of Linux-PAM
    .with_all_files()                     // files holds every PAM file of the device

struct Finding { severity, kind, stack: Option<Stack>, module: Option<&'static str>,
                 place: Option<Place>, service: Option<Place>, count }
enum Stack { Auth, Account, Password, Session }
struct Place { file: usize, line: u32 }
```

## Input/output formats

Input: named texts as bytes. Output: `Findings` with `iter`, `contains` (`None` if
findings were dropped and it is not known), `dropped`, `highest_severity`. `Display` gives
one line per finding. A finding that several services share, because they include the same
line, is stored once with a count.

## Severities

This crate's own, with the same steps as the sibling audits. High: somebody can get in
without a check, nobody can get in, or the text was not judged completely. Medium: a
protection is missing, or the text does not mean what it seems to say. Low: could be
better, or a detail is unclear. Info: worth knowing. The codes and conditions are in the
package's `README.md`.

Agreement with other packages:

- `account-file-audit`: DES and bigcrypt High, MD5 Medium, bcrypt with a cost below 10
  Medium, SHA-256 and SHA-512 below 5000 rounds Medium and below 100,000 Low. The same
  here. An account **with** an empty password is High there; here `nullok` alone is
  Medium, since the text does not show whether such an account exists.
- `sshd-config-audit`: "nobody can log in" High. The same here.
- `lighttpd-config-audit`: programs in `/tmp` and similar places High, a missing include
  High, an unknown module Low, misleading characters Medium. The same here. No limit of
  attempts is Info there, because lighttpd cannot do it. PAM can, so it is Medium here.
- `auth-throttle`: more than 100 failures in a row are too many (NIST SP 800-63B-4,
  section 3.2.2). The same number is used here.

## Invariants

- No text of the input in a result, `Debug`, `Display` or panic message.
- No panic on any input.
- What cannot be judged gives a finding: unknown module, unseen file, a limit reached.
- An unknown module is never counted as a check, and never as open without a finding.
- An unknown version is judged like the worst one, for every finding.
- If a stack can be passed without the success of a check, there is a finding, within the
  limits that `docs/design.md` lists.

## Resource limits

`FINDINGS` findings. At most 64 texts of 64 KiB, 64 entries in a stack, 15 includes
inside each other, 64 services in `pam.conf`, and 8 MiB of text read again for the
services in total. If one is reached, a High finding says so. No heap, no recursion.

## Error model

No errors. Everything is a finding.

## Dependencies / features

None at run time. `proptest` for tests, `libfuzzer-sys` in the fuzz package. Features
`alloc` and `std` are reserved.

## Licensing rationale

MIT OR Apache-2.0. Module names, options, return values and rules are facts of an
interface. The implementation is new. The author opened no file that is under the GPL only;
for the review see `THIRD_PARTY_NOTICES.md` of the package.

## Threat model

The input is the owner's own file and may be damaged or prepared to hide something. The
crate must not panic, run long or print content, and must not stay silent about what it
did not understand.

## Synthetic examples

```text
auth required   pam_faillock.so preauth
auth sufficient pam_unix.so
```

`preauth` says yes to everybody who is not locked, and a wrong password is ignored:
`PAM-STACK-OPEN` at line 1.

## Acceptance cases

1. Every code occurs in the expected result of a test.
2. The usual stacks of Debian, Fedora, Arch and the manual of `pam_faillock` give no
   finding of severity High.
3. `pam_faillock preauth` or `pam_securetty` before a check that is only `sufficient`,
   without a refusal after it, is reported as open.
4. A jump past the check, or past the refusal, is reported.
5. An unknown module alone is neither a check nor silent.
6. A text that is not supplied, a cycle and a reached limit are reported.
7. No text of the input occurs in the output, also for truncated and damaged texts.
8. Arbitrary bytes do not panic, and a small capacity loses no severity.

## Validation status

NOT_RUN. Nothing was compiled or executed.
