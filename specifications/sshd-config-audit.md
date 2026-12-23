# Specification: embedded-sec-sshd-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-58 |

## Problem

The owner of an embedded Linux device wants to know what its OpenSSH server
allows. Reading `sshd_config` line by line misleads: the first value of a keyword
counts and not the last, a `Match` block replaces values for some connections,
an `Include` near the top wins over everything below it, a missing keyword means
a default that changed between versions, and `PasswordAuthentication no` alone
does not switch passwords off.

Input: the bytes of `sshd_config`, or of the output of `sshd -T`. The caller says
which, and may state the OpenSSH version. Output: typed findings with stable
codes, severities and line numbers.

## Non-goals

- Network access, file access, following `Include`, changing a configuration.
- Dropbear. It has no such file; it is configured by command line options.
- `ssh_config`, `authorized_keys`, PAM files, key files, the command line of sshd.
- Which users or addresses a `Match` block covers, and the combined effect of
  several blocks that match the same connection.
- Known vulnerabilities of an OpenSSH version.

## Evidence of gap

Checked 2026-12-23: crates.io API queries `sshd_config`, `sshd`, `ssh config
audit`, `sshd audit`, `openssh hardening`, `ssh hardening`, `lynis`, `cis
benchmark`, `sshd lint`; a GitHub search for `sshd_config` in Rust. Nothing was
built. Negative search results are not proof of absence.

| Candidate | Version, licence | no_std | What it does | Missing |
|---|---|---|---|---|
| [`sshd-config`](https://crates.io/crates/sshd-config) | 0.8.0, MIT OR Apache-2.0, Rust 1.98 | no (`BTreeMap`, `String`, `Path`; needs `serde`) | Closest parser: reads files with `Include` and `sshd -T`, says which file sets a keyword first | "not a validator or a linter" (its README); keeps all values, no redaction |
| [`u2secure`](https://crates.io/crates/u2secure) | 0.7.0, MIT OR Apache-2.0 | no | Linux hardening tool; compares a few keywords with its own targets | tool, not a library; no `Match`, no versions |
| [`vps-ready`](https://crates.io/crates/vps-ready) | 0.8.0, MIT OR Apache-2.0, Rust 1.98 | no | Tool that audits and hardens a server | the same |
| [`pledgeshield`](https://crates.io/crates/pledgeshield), [`sootmark-persistence`](https://crates.io/crates/sootmark-persistence) | 0.0.2 MIT; 0.4.1 MIT OR Apache-2.0 | no | Tools that look at two to five keywords | the same |
| [`bulwark-core`](https://crates.io/crates/bulwark-core) | 0.1.1, **AGPL-3.0-or-later** | not checked | searched for keyword names only, otherwise not read | - |
| [sshdlint](https://github.com/subnetsmith/sshdlint) | GitHub only, MIT | no | Closest linter: first value wins, `Match`, repeated values, weak algorithms | judged by its README: no defaults, versions, `sshd -T`, PAM or `AuthenticationMethods`; prints values |
| [verifconf](https://github.com/AVALON-NETWORK/verifconf) | GitHub only, MIT | no | Tool with proofs for its analysis; follows `Include`, knows the PAM case | judged by its README: no versions, no `AuthenticationMethods`; prints values |

Decision: **CREATE**. The gap is a library without `std` that judges the
effective state, says what it cannot know, and repeats nothing from the input.

## Sources

OpenSSH portable, tag **V_10_6_P2**, commit
`d449e662b6b8b8cb20e852d8084c269af1c5e8f1` (BSD-style licences, `LICENCE` read in
part). Read, not copied or translated: `servconf.c`, `servconf.h`, `misc.c`,
`match.c`, `kex-names.c`, `cipher.c`, `groupaccess.c`, `addrmatch.c`,
`auth2-methods.c`, `auth2*.c`, `auth-pam.c`, `myproposal.h`, `sshd_config`,
`sshd_config.5`.

For defaults and older behaviour: `servconf.c` and `myproposal.h` of 6.0, 6.6,
6.7, 6.9, 7.0 to 7.6, 7.9, 8.0 to 8.8, 9.0, 9.1, 9.8, 9.9 and 10.0, and the release
notes at `https://www.openssh.com/txt/release-<version>` of 7.0, 7.1, 7.4, 7.5, 8.0 to
8.2, 8.5, 8.7, 8.8, 9.1, 9.5, 9.8, 9.9 and 10.0 to 10.6.

Algorithm ratings: `embedded-sec-ssh-policy` in this repository, by reading. Its
sources are RFC 9142, 8332, 8758, 4344, 6194 and the OpenSSH release notes.
`ssh-audit` was not opened (parts are GPL-3.0).

## Syntax (current OpenSSH)

| Case | sshd | This crate |
|---|---|---|
| Line | split at line feed; space, tab, carriage return trimmed | the same |
| NUL byte | the rest of the line is dropped with its line feed, so the next line is joined to it | finding, nothing is evaluated |
| Keyword | any letter case; ends at space, tab, `=` or `"`; one `=` allowed; may be quoted | the same |
| Quote in the keyword not closed | line is skipped without a message | finding |
| Arguments | separated by space and tab; `'` and `"`; backslash escapes; `#` at the start of an argument begins a comment, inside it does not | the same |
| Quote in the arguments not closed, argument missing or left over, bad value, unknown keyword | refuses to start | finding |
| `AuthorizedKeysCommand`, `AuthorizedPrincipalsCommand` | the rest of the line as it stands; starts with `/` or is `none`, else sshd refuses to start | the same |
| Letter case of values | ignored for `yes`, `no` and most others; exact for `PermitTunnel`, `PermitUserEnvironment`, method and algorithm names | the same |
| Keyword repeated | first value counts | the same, and a finding if the values differ |
| `Port`, `ListenAddress`, `AllowUsers`, `DenyUsers`, `AllowGroups`, `DenyGroups` repeated | all count | the same |
| `Match` | until the next `Match` or the end; its values replace the global ones; among matching blocks the first counts; `Match all` applies to every connection | the same; every other block is judged alone against the global values |
| Global-only keyword in `Match` | refuses to start | finding |
| `Include` | read at its place | finding |

OpenSSH 8.6 and older read arguments differently (no single quotes or escapes, a
`#` anywhere starts a comment). The crate always uses the current rules.

## Defaults

Compared in the sources above. They are upstream defaults; distributions change
some.

| Keyword | Default |
|---|---|
| `PermitRootLogin` | `yes` up to 6.9, `prohibit-password` from 7.0 |
| `PasswordAuthentication`, `PubkeyAuthentication`, `StrictModes`, `AllowTcpForwarding`, `AllowAgentForwarding`, `AllowStreamLocalForwarding`, `IgnoreRhosts` | `yes` |
| keyboard-interactive | on. Up to 8.6 through `ChallengeResponseAuthentication yes` |
| `UsePAM`, `PermitEmptyPasswords`, `HostbasedAuthentication`, `PermitUserEnvironment`, `X11Forwarding`, `GatewayPorts`, `PermitTunnel`, `DisableForwarding`, `GSSAPIAuthentication` | `no` |
| `MaxAuthTries`, `LoginGraceTime`, `LogLevel` | 6, 120 seconds, `INFO` |
| Ciphers, MACs | weak or legacy names up to 6.6 |
| Key exchange | weak names up to 6.6, `diffie-hellman-group14-sha1` up to 8.1 |
| Key algorithms | `ssh-dss` up to 6.9, `ssh-rsa` up to 8.7 |
| `CASignatureAlgorithms` | `ssh-rsa` up to 8.1 |

Without a stated version, `PermitRootLogin`, `PasswordAuthentication`,
keyboard-interactive, `UsePAM` and the algorithm lists are unknown. The others
never changed from 6.0 to 10.6 and are assumed, with one Info finding. In the
output of `sshd -T` a missing keyword is always unknown.

## Passwords

- Keyboard-interactive takes passwords only through PAM on Linux, so both
  `KbdInteractiveAuthentication` and `UsePAM` must be on.
- Up to 8.6, `ChallengeResponseAuthentication` decides. `yes` (the default)
  switches keyboard-interactive on even if the global
  `KbdInteractiveAuthentication` is `no`; `no` switches it off even if the other is
  `yes`. `KbdInteractiveAuthentication no` in a `Match` block does switch it off for
  those connections. From 8.7 the two are one keyword and the first counts.
- `AuthenticationMethods` holds lists; one of them has to be completed. Lists with
  a method that is off are skipped. A password is a second factor only if no
  usable list consists of `password`, `keyboard-interactive` and `none` alone.
- `prohibit-password` bans all password methods for root from 7.1. In 7.0 a wrong
  comparison in `auth_root_allowed` let every method pass (release notes of 7.1).
  Up to 6.9 the older spelling `without-password` banned only the method
  `password`, not keyboard-interactive and not `none` with an empty password.

Each method is "on", "off" or "unknown". A finding that claims something uses the
certain state, a finding that warns uses the possible one.

## Forwarding

`DisableForwarding` (from 7.4) covered neither X11 nor the agent up to 9.9, and
not tunnels up to 10.3 (`session.c`, release notes of 10.0 and 10.4).

## `Match` and `Include`

- For every conditional block the access findings are computed again with the
  values of the block over the global ones. Those that the global state does not
  have are reported with the scope "some connections".
- A value in a block that is weaker than the global one, but gives no such
  finding by itself, is `SSHD-MATCH-LOOSENS`.
- `Include` before a judged global keyword is Medium, because its files win.
  A later one is Low: it can set what is missing, and its own `Match` blocks can
  override anything. Inside a `Match` block it is Medium.

## Public API (sketch)

```rust,ignore
pub fn audit<const N: usize>(
    text: &[u8], input: Input, version: Option<OpenSshVersion>) -> Findings<N>;

enum Input { File, Effective }
OpenSshVersion::new(major, minor)
struct Finding { severity, kind, scope, line, related, count }
enum Scope { Everywhere, SomeConnections }
```

There is no public parsed configuration.

## Finding codes

The README has the table with severities and conditions. It is the reference.

## Invariants

- No panic on any input. Two passes over the text, constant work per element, no
  recursion, no allocation.
- No output contains text from the input. Findings name keywords by an enum.
- `len + dropped` is the number of findings.
- Whatever is not understood in a judged keyword has a finding.

## Resource limits

See the README. Estimates, not measurements.

## Error model

No error type. Whatever cannot be read is a finding.

## Dependencies / features

None at runtime. `alloc` and `std` exist per repository skeleton and change
nothing. Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Own code, written from the behaviour described above. Keyword and algorithm names
are facts. MIT OR Apache-2.0.

## Threat model

- Hostile text: bounded, no panic, nothing of it is echoed.
- Leakage: user names, addresses, paths and comments. What remains visible: which
  keywords are used, on which lines, and what the findings say about them.
- A wrong "fine": known gaps are listed in the README.

## Acceptance cases

Every finding present and absent, the rows of the syntax table, both inputs,
defaults on both sides of each version change, `Match` and `Include` in every
position, output searched for values of the input, no panic on arbitrary bytes.

## Validation status

NOT_RUN.
