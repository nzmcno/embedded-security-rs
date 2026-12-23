# Report agent-58 — sshd-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No repository scripts and no
state-changing git commands. Only owned paths were written. Used in the shell besides reading: downloads of
public sources and release notes, crates.io and GitHub queries, `cp` and `cmp` for the licence files, Python
one-off snippets and `sed` for text edits on own files, `grep`/`awk` checks (codes, names, line lengths, counts).

## Decision

| Capability | Decision | Output |
|---|---|---|
| sshd-config-audit (P2) | CREATE `embedded-sec-sshd-config-audit` | crate, `specifications/sshd-config-audit.md`, `tasks/sshd-config-audit.md` |

`sshd-config` 0.8.0 reads the file and `sshd -T`, but needs `std` and judges nothing (its README says so).
`u2secure` is a tool that compares a few keywords. `sshdlint` and `verifconf` are the closest linters, judged by
their README. The specification has the comparison. In `bulwark-core` (AGPL) one search for keyword names was
made; only counts and a file name were seen, the source was not read. `ssh-audit` was not opened.

## Sources read

OpenSSH portable V_10_6_P2 (commit d449e662b6b8b8cb20e852d8084c269af1c5e8f1), `servconf.c` and `myproposal.h` of
older releases from 6.0 on, release notes. The list is in the specification. Nothing was copied.

## Results that differ from what one might expect

- `PasswordAuthentication no` leaves passwords on through keyboard-interactive and PAM. Up to 8.6,
  `KbdInteractiveAuthentication no` alone does not help; the old name is needed.
- `sshd -T` prints `without-password` in every version, so this spelling does not mean an old server there.
- `DisableForwarding` did not cover X11 before 10.0 and tunnels before 10.4 (release notes).
- A quotation mark that is not closed inside the keyword makes sshd skip the line without a message.
- `Match all` replaces global values, but not those that sshd reads only once; there the first line counts.

## Choices

- A missing value whose default depends on the version is unknown (Medium), not fine.
- Lines that keep sshd from starting are High, since that can cost the access to a device.
- Each `Match` block is judged alone against the global values. A weaker value in it always gives a finding.
- No parsed configuration in the API.
- Severities are own values. Algorithm ratings follow `ssh-policy`; `docs/design.md` lists the differences.

## Static self-review

All files were read as a compiler would, and the expected values of the tests were traced by hand. Every finding
code occurs in a test. Fixed on the way:

1. `ssh-mldsa44-ed25519` and its certificate, part of the 10.6 default, were unknown. Added, with a test that
   holds names of the current defaults.
2. An unknown algorithm in a file was Low, although sshd refuses to start with it. Now Medium.
3. `Match version x User y` was treated as if the version were the only condition.
4. A comment that contains a quotation mark directly after `#` was reported as an ignored line.
5. A test expected a finding about `ChallengeResponseAuthentication` that the crate does not give. The README now
   says that the ineffective one of the two names has no finding.
6. A row in `docs/design.md` had a claim without a source. Removed.

## Registry record

```json
{"id":"sshd-config-audit","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/sshd-config","https://crates.io/crates/u2secure","https://crates.io/crates/vps-ready","https://crates.io/crates/pledgeshield","https://crates.io/crates/sootmark-persistence","https://crates.io/crates/bulwark-core","https://github.com/subnetsmith/sshdlint","https://github.com/AVALON-NETWORK/verifconf","https://github.com/openssh/openssh-portable"],"gap":"Existing crates parse sshd_config with std or are hardening tools; none found that judges the effective state in no_std with version-dependent defaults, Match, PAM and AuthenticationMethods, and repeats nothing from the input","target":"PORTABLE_NO_STD","license_review":"No runtime dependencies; OpenSSH portable (BSD-style) read, not copied; ssh-audit not opened","owner":"agent-58","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-sshd-config-audit","dependencies":[],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":32,"tests":"30 unit, 43 integration, 4 property, 1 doc, 1 fuzz target; authored, not run"}
```

`files` counts the package only.

## Open points

- Nothing was compiled or run, and nothing was compared with a real sshd. `docs/validation.md` says how.
- Not visible to the crate: files behind `Include`, the command line of sshd, PAM, patches of distributions.
- The combined effect of several matching `Match` blocks is not evaluated.
- The parser rules of 10.6 are used for every version. Which keywords older versions allowed in `Match`, and which
  algorithms a version still has, is not checked.
- Defaults were compared for the releases listed in the specification, not for each one in between.
- Weak names in old defaults are listed as examples, enough for the rating, not completely.
- Sizes in the README are estimates.
