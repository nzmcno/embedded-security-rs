# reviewer-64: embedded-sec-sshd-config-audit

Date: 2026-12-23. By reading only. Nothing was compiled, no test, example or fuzz target was run, no git state was changed. Edited: the crate, `specifications/sshd-config-audit.md`, this file. Some one-line replacements in documentation and two renames in code were made with `sed`, the rest with the edit tool.

Sources: OpenSSH portable at tag V_10_6_P2, and `servconf.c`, `myproposal.h`, `auth.c`, `auth2*.c`, `session.c`, `sshd.c` of selected releases from 6.0 to 10.5; release notes of 6.7, 7.0, 7.1, 7.4, 7.5, 8.1 and 10.0 to 10.6. Read for facts, nothing copied. ssh-audit and bulwark-core were not opened.

Compile errors found: 0.

## Fixed

| Place | Issue | Fix |
|---|---|---|
| `src/access.rs` `root_before_7_1` | **Silent root login.** In 7.0 a comparison in `auth_root_allowed` lacks `== 0`, so `prohibit-password`, also the default, lets root in with a password. The crate called 7.0 fine | High `SSHD-ROOT-PASSWORD` for 7.0; `SSHD-ROOT-OLD-VERSION` covers it |
| same | Up to 6.9 `without-password` banned only `password`. An empty root password passes through the method `none` | counted |
| `src/access.rs` `forwarding` | `DisableForwarding` did not stop agent forwarding up to 9.9 | Info `SSHD-FORWARDING` |
| `src/report.rs` `run`, `src/text.rs` `split_line` | A NUL byte drops the line feed, so the next line is joined to it. `# x<NUL>` hides the line below. The crate judged that line as valid | `SSHD-NUL-BYTE`, High, nothing evaluated |
| `src/settings.rs` `keyboard` | Up to 8.6 "either name is enough" is wrong. `ChallengeResponseAuthentication` decides, and a `Match` block can switch the method off | rewritten, also for `sshd -T`; gave false alarms |
| `src/report.rs` `judged` | A value in a block after `Match all` was used although the first one wins | `SSHD-VALUE-IGNORED`, not used |
| `src/value.rs` `read_value` | Commands without an absolute path, in quotation marks, or `none # x` were accepted. sshd refuses them | invalid |
| `src/algorithm.rs` `KEY_EXCHANGE` | `diffie-hellman-group15-sha512`, `-group17-sha512` and `mlkem1024nistp384-sha384` were never in OpenSSH | unknown |
| `src/algorithm.rs` `check` | Cipher or MAC list with a leading comma is refused; only Low was given | High `SSHD-ALGORITHM-LIST` |
| `src/report.rs` `algorithms` | Certificates in `CASignatureAlgorithms` are refused | the same |
| `src/keyword.rs` `is_newer_than` | Four keywords were taken as known one or two releases too early | 6.1, 6.8, 7.8 |
| `README.md` | `SSHD-ROOT-LOGIN` said that no password is enough; it is also given if that is unknown | corrected |
| `docs/design.md` | Weak is High in `ssh-policy` and Medium here, legacy Medium and Low; only `none` was explained | explained |
| Specification | NUL byte, commands, keyboard-interactive up to 8.6, root before 7.1, `DisableForwarding` | corrected |

Tests: new cases in `src/settings.rs`, `src/value.rs`, `src/algorithm.rs`, `src/keyword.rs`, `tests/access.rs`, `tests/matching.rs`, `tests/server.rs`, `tests/syntax.rs`. Expected results changed for 7.0 and for `DisableForwarding` before 10.0 or without a version. The fuzz target knows the new finding.

## Checked without a finding

- All 128 names and their place (global or in `Match`) agree with `servconf.h` of 10.6 (text comparison).
- Splitting of arguments, letter case, numbers, times, `AuthenticationMethods`, accumulating lists, defaults.
- Ratings of algorithms agree with `embedded-sec-ssh-policy`.
- Redaction: findings carry keywords, lines and counts only.
- README advice: a second way in, `sshd -t`, an open session and a test login come first. Nothing in it weakens a server.

## Open

See "Static review (independent)" in `docs/validation.md`. The most important ones:

- `prohibit-password` without a stated version could be 7.0. Named in the README, no finding.
- `RefuseConnection yes`, a command without its user keyword, and invalid addresses in `AllowUsers` give no finding, although nobody gets in or sshd does not start.
- `Match all` and a later block that use different names for keyboard-interactive.
- The behaviour of 7.0, of 8.6 and of NUL bytes was concluded from the source. Confirm it with real versions.

## Confidence that it compiles

High. This is an estimate, not a compilation result.
