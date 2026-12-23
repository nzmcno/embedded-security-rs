# Specification: embedded-sec-sudoers-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-87 |

## Problem

`/etc/sudoers`, the files in `/etc/sudoers.d` and `/etc/doas.conf` say who may act as
root. Many rules give away more than they seem to. An editor or a pager that runs as
root opens everything. `NOPASSWD` stays in force for the commands behind it. A
command that is refused after `ALL` can be reached in another way. A file in
`sudoers.d` with a dot in its name is not read at all. The owner of a device supplies
the texts and gets typed findings with stable codes, severities, a file index and
line numbers.

The two worst errors of such a crate are a rule that opens root and gives no finding,
and a protection that is believed but does not work.

## Non-goals

- Running anything, reading files, or deciding whether a person may do something.
- Rules from LDAP, SSSD or a group plugin, and the file `sudo.conf`.
- Describing how a command is misused. A finding says only that it leads to more rights.
- Returning names, hosts, paths, arguments or other text of the input.
- Checking whether sudo accepts every value.

## Evidence of gap

Checked 2026-12-23 with the crates.io API, first page of 20 each: `sudoers` (85
results), `sudo-rs` (6), `doas` (82), `doas.conf` (1), `sudoers parser` (25), `sudo
policy audit` (599), `opendoas` (3), `pledgeshield` (1), `privilege-escalation-audit`
(0), `sudoers-lint`. The source of eight candidates was read in part; nothing was built.
Negative search results are not proof of absence.

| Project | License (`Cargo.toml`) | What it does | Missing |
|---|---|---|---|
| [sudo-rs](https://crates.io/crates/sudo-rs) 0.2.16 | Apache-2.0 OR MIT | a sudo in Rust, with a parser in `src/sudoers/` | see below |
| [pledgeshield](https://crates.io/crates/pledgeshield) 0.0.2 | MIT | opens `/etc/sudoers` itself; reports lines that contain `NOPASSWD`, and `ALL=(ALL:ALL) ALL` for unusual names | std; no aliases, continued lines, `Defaults` or doas; repeats the line in the finding |
| [sootmark-persistence](https://crates.io/crates/sootmark-persistence) 0.4.1 | MIT OR Apache-2.0 | lists sudoers entries for forensics | std; does not judge |
| [unbidden](https://crates.io/crates/unbidden) 0.3.4 | MIT | lists what starts by itself, with sudoers and `doas.conf` | std; does not judge what a rule gives away |
| [grantctl](https://crates.io/crates/grantctl) 1.0.0 | MIT | writes a sudoers file and calls `visudo` | no parser |
| [doas](https://crates.io/crates/doas) 0.1.0, [dosu](https://crates.io/crates/dosu) 0.0.2, [doas-rs](https://crates.io/crates/doas-rs) 0.1.0 | MIT; BSD-2-Clause; not seen | programs like doas | no audit |

**Why the parser of sudo-rs is not reused.** In 0.2.16, `src/lib.rs` declares
`pub(crate) mod sudoers`; only the three `main` functions are public. The crate needs
std, `libc` and `glob`, edition 2024 and Rust 1.85. Its parser resolves paths on the
running machine and refuses what sudo-rs does not support, while an audit has to read
what the original sudo accepts. Its README says that parts may become crates of their
own later. Then this decision should be looked at again.

In this repository, `account-file-audit` says that it does not check `sudoers`.

Decision: **CREATE**. No candidate was found with the queries above that judges
sudoers or `doas.conf` in `no_std` without repeating the text.

## Sources

Read to learn the rules. No text, no table in its order and no code was copied.

- **[MAN]** `sudoers(5)` of sudo 1.8.20, 1.8.26, 1.8.28, 1.8.31p2, 1.9.0, 1.9.3, 1.9.5p2,
  1.9.8, 1.9.10, 1.9.13p3, 1.9.14, 1.9.15p5, 1.9.16p2, 1.9.17p2 and of the branch
  `main`, from <https://github.com/sudo-project/sudo>.
- **[SRC]** the same project, branch `main` on 2026-12-23 (the commit was not recorded):
  `toke.l`, `gram.y`, `toke_util.c`, `match.c`, `match_command.c`, `alias.c`,
  `lookup.c`, `defaults.c`, `def_data.in`, `env.c`, in parts.
- **[NEWS]** the file `NEWS` of `main`, and the advisories below
  <https://www.sudo.ws/security/advisories/>.
- **[RS]** sudo-rs 0.2.16: `README.md`, `docs/man/sudoers.5.md`, `src/sudoers/`,
  `src/defaults/`.
- **[DOAS]** OpenDoas 6.8.2, <https://github.com/Duncaen/OpenDoas>: `parse.y`, `doas.c`,
  `env.c`, `doas.conf.5`, `doas.1`; the two manual pages of OpenBSD `master`.

## How sudo reads the text

| Case | Rule | Source | This crate |
|---|---|---|---|
| NUL byte | the rest of the line is ignored | [SRC] | the same, and a finding |
| Carriage return | accepted only in front of a line end | [SRC] | the same |
| Comment | `#` that no digit and no `-digit` follows; a backslash at its end continues nothing | [SRC] | the same |
| `#1000 ALL=…` | a rule for user ID 1000, not a comment | [MAN] | the same |
| `#include`, `#includedir` | only at the very start of a line and with a blank behind; otherwise a comment | [SRC] | the same, and a finding for the comment |
| `@include`, `@includedir` | since 1.9.1 | [NEWS] | the same |
| `@includedir` | skips names with a dot or with `~` at the end; order by byte value; not into deeper directories | [MAN], [SRC] | the same |
| `%h` in the path of an include | stands for the short name of the host | [MAN], [SRC] | not known; finding unless a text has the same name with `%h` |
| Includes inside each other | error after 128 levels, so also for a text that includes itself; the same in sudo-rs | [SRC], [RS] | finding |
| Continued line | backslash, blanks, line end | [SRC] | the same |
| Letter case | counts for `ALL`, tags, options and aliases | [SRC] | the same |
| Alias | capital letter, then capital letters, digits, `_`; may be used before it is defined; a second definition is an error and the first one counts | [MAN], [SRC] | the same |
| Undefined alias | for users, hosts and run-as users compared as a plain name; for commands it matches nothing | [SRC] | the same, and a finding |
| `!!` | cancels out | [MAN] | the same |
| Run-as list, tags, `CWD`, `CHROOT` | stay in force for the later commands of the list, up to the next `host =` | [MAN], [SRC] | the same |
| `()` | only as oneself | [MAN] | the same |
| No run-as list | `runas_default`, which is root unless set | [MAN] | the same |
| Which rule counts | the **last** one that matches, also inside a list | [MAN] | refusals are compared with later rules |
| Arguments | none in the rule: any. `""`: none. Otherwise compared as one string; `*` and `?` also match blanks and slashes, for `sudoedit` not slashes | [MAN], [SRC] | the same |
| Path ending in `/` | every program directly in that directory | [MAN] | the same |
| `^…$` | regular expression, since 1.9.10 | [NEWS] | not evaluated, finding |
| Command without `/` | error, except `ALL`, `list` and `sudoedit` | [MAN] | finding |
| `/any/path/sudoedit` | read as `sudoedit` | [SRC] | the same |
| Error in a line | before 1.9.3 sudo stops; since then it drops the entry and goes on | [NEWS] | finding; what stands before the error is judged |
| Unknown option, wrong value | warning, ignored | [SRC] | finding |
| Order of `Defaults` | the last one counts; those for a host, user, run-as user or command are applied on top | [MAN] | the last global one counts; each other one is judged on its own |

## Facts that decide findings

| Topic | Fact | Source |
|---|---|---|
| `use_pty` | on since 1.9.14 | [NEWS] |
| `ALL` as command | implies `SETENV` | [MAN] |
| `SETENV`, `setenv` | variables from the command line are not filtered | [MAN] |
| `CHROOT`, `runchroot` | called outdated since 1.9.17p1 | [NEWS] |
| `exempt_group` | its members need no password, and `secure_path` does not hold for them | [MAN] |
| `secure_path` | not set unless compiled in; the file that comes with sudo sets it since 1.9.16 | [MAN], [NEWS] |
| `timestamp_type` | since 1.8.21; before, `!tty_tickets` | [NEWS] |
| `!` after `ALL` | the manual warns that it cannot really refuse a command | [MAN] |
| CVE-2019-14287 | before 1.8.28, `(ALL, !root)` does not keep root out | [NEWS], advisory |
| CVE-2019-18634 | 1.7.1 to 1.8.30 with `pwfeedback` | advisory |
| CVE-2021-3156 | 1.7.7 to 1.7.10p9, 1.8.2 to 1.8.31p2, 1.9.0 to 1.9.5p1, whatever the rules | advisory |
| CVE-2023-22809 | 1.8.0 to 1.9.12p1, `sudoedit` rules open other files | advisory |
| CVE-2023-27320 | 1.9.8 to 1.9.13p1, a user of a rule with `CHROOT`; `runchroot` is not concerned | advisory |
| CVE-2025-32462 | 1.8.8 to 1.9.17, rules for other hosts | advisory |
| CVE-2025-32463 | 1.9.14 to 1.9.17, whatever the rules | advisory |

## How sudo-rs 0.2.16 differs

- Not supported, the line is refused: digests, regular expressions, netgroups, IP
  addresses as hosts, `INTERCEPT`, `CHROOT`, `TIMEOUT`, `NOTBEFORE`, `NOTAFTER`, `ROLE`,
  `TYPE`; wildcards in arguments, except for a single `*` as the last one.
- Read but ignored: `LOG_INPUT`, `LOG_OUTPUT`, `MAIL`, `FOLLOW` and their opposites.
- `env_reset` is always on, `visiblepw` always off, `verifypw` always `all`.
- `pwfeedback` and `use_pty` are on by default. A password is remembered for 15 minutes.
- `timestamp_type` can only be `tty` or `ppid`; a negative `timestamp_timeout` is refused.
- Most `Defaults` of sudo are unknown to it and give a warning.
- `/etc/sudoers-rs` is read instead of `/etc/sudoers` if it exists.
- The text has to be UTF-8.

## How doas reads the text

OpenDoas 6.8.2. OpenBSD has the same grammar by its manual; its source was not read.

- One rule per line: `permit` or `deny`, options, a name, `:group` or number, then `as`,
  `cmd`, `args`. `deny` has no options.
- The last matching rule counts. Without one, the answer is no.
- `cmd` is compared letter by letter with what the person typed; there are no wildcards.
  `deny … cmd su` does not cover `/bin/su`. `args` alone: no arguments. No `args`: any.
- `nopass` together with `persist`, two `setenv`, an open quote, a NUL byte outside of
  a comment, or a last rule without a line feed behind it are errors. **Any error makes
  doas refuse everything.**
- A word with quotes, or one that goes on in the next line, is never a keyword. A word
  with another escape is: `no\pass` is `nopass`.
- `keepenv` keeps every variable of the caller, except those that doas sets itself.
- `setenv { NAME }` and `NAME=$OTHER` take values from the caller.
- doas refuses a file that is not owned by root or that others may write.

## Public API (sketch)

```rust,ignore
pub fn audit_sudoers<const N: usize>(files: &[File<'_>], policy: &Policy<'_>) -> Findings<N>;
pub fn audit_doas<const N: usize>(text: &[u8], policy: &Policy<'_>) -> Findings<N>;

File::new(name: &str, text: &[u8])     // the first one is /etc/sudoers
Policy::new(Program::Sudo(Version::new(1, 9, 17, 2)))  // or Unknown, SudoRs
    .with_administrators(&["%wheel"])  // may have full rights with a password
    .with_shared_groups(&["staff"])    // groups that everybody is in
    .with_all_files()                  // files holds everything that is included

struct Finding { severity, kind, place: Option<Place>, option: Option<&'static str>,
                 related: Option<Place>, count }
```

## Input/output formats

Bytes of the files as they are on the device. Findings carry codes, places, numbers and
names from the crate's own tables.

## Invariants

- No finding, `Display` or `Debug` contains text of the input or of the policy.
- `highest_severity` and the total count do not depend on `N`.
- What the crate cannot follow gives a finding: missing texts, regular expressions,
  unknown programs, unknown options, limits.
- An unknown version is judged like the worst one, for every finding.
- A program that leads to full rights counts like `ALL` in the same place.

## Resource limits

This crate's own: 64 texts, 64 aliases, 16 includes and 16 aliases inside each other, 32
refusals, 4 MiB of text read again for aliases, 512 bytes for a path, for arguments and
for a value. Beyond a limit there is a finding: `SDO-LIMIT`, for a long path
`SDO-COMMAND-NOT-JUDGED`; long arguments count as free ones. Each text is read once, where
it is included first; a second include gives `SDO-LIMIT`. No heap, no recursion.

## Error model

No errors. Whatever the text is, the result is a list of findings.

## Dependencies / features

None at run time. `proptest` for tests, `libfuzzer-sys` for the fuzz target. Features
`alloc` and `std` are reserved.

## Licensing rationale

sudo is under an ISC-style licence, OpenDoas under ISC, sudo-rs under Apache-2.0 OR MIT.
They were read for facts. The implementation, the wording and the tables are new and in
alphabetical order. The table of programs comes from general knowledge of what these
programs do, not from a collection of misuse techniques. The crate is MIT OR Apache-2.0.

## Threat model

The text comes from the owner, but can be damaged or hostile: it must not cause a panic,
an endless loop or unbounded work, and no secret in it may reach the output. A mistaken
"nothing found" is worse than a finding too many. A result says where a device is open and
has to be kept private.

## Synthetic examples

`bob ALL = NOPASSWD: /sbin/reboot, /usr/bin/vi` gives `SDO-NOPASSWD-CARRIED` (Info) and
`SDO-COMMAND-FULL-NOPASSWD` (High) for `vi`.

## Acceptance cases

- Rights to everything, with and without a password, for a person, a group, everybody,
  root; directly, through aliases, through a directory, a wildcard, `SETENV`, `CHROOT`.
- A tag that carries over, one that is taken back, one that ends at the next `host =`.
- Refusals after `ALL`, in a rule of their own, through an alias, cancelled later.
- `#1000`, `#include` with leading blanks, files with a dot, nested and circular includes.
- Aliases: undefined, defined twice, unused, circular, used before the definition.
- Each judged option, with a later one that takes it back.
- Each version limit, one below and one above, and without a version.
- The same cases for doas as far as they exist there.
- Truncated and damaged texts, more than `N` findings, each limit.
- No run of eight characters of a name, path, host or secret in any output.

## Validation status

NOT_RUN. Nothing was compiled or executed.
