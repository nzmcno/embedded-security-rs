# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of `sshd_config` and of the output of `sshd -T`, with defaults of OpenSSH 6.0 to 10.6, `Match` blocks, `AuthenticationMethods`, keyboard-interactive with PAM, algorithm lists, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Static review (reviewer-64):
  - New finding `SSHD-NUL-BYTE`; a text with a NUL byte is not evaluated.
  - `SSHD-ROOT-PASSWORD` for `prohibit-password` in 7.0, and for `without-password` with empty passwords up to 6.9. `SSHD-ROOT-OLD-VERSION` covers 7.0.
  - Up to 8.6, `ChallengeResponseAuthentication` decides about keyboard-interactive; a value in a `Match` block can still switch it off.
  - `SSHD-FORWARDING` for the agent despite `DisableForwarding` up to 9.9 or without a version.
  - A value after `Match all` in a later block gives `SSHD-VALUE-IGNORED` and does not count.
  - `AuthorizedKeysCommand` and `AuthorizedPrincipalsCommand` need an absolute path or `none`. Key exchange names that OpenSSH never had are unknown. More forms of lists give `SSHD-ALGORITHM-LIST`.
  - `SSHD-KEYWORD-TOO-NEW` corrected for four keywords.
