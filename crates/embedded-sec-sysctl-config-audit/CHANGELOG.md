# Changelog

## 0.1.0 — unreleased

- Initial experimental source: files and order of procps, BusyBox and systemd, 43 settings, rules for `all`, `default`, patterns and interfaces, lines without effect, findings without text of the files, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- After the independent review: weak `all` next to a good `default`, excluded interfaces, exclusions behind a line, `ip_forward` set back to 0, `sysrq` masks with every function, sockets in `core_pattern`, numbers over 32 bits, a note for `secure_redirects = 1`.
- `kernel.sysrq` has the same scale in every crate of the project: 1, 510 and 511 are Medium (were High), as is an unclear value; masks of only 16, 32 and 128 give `SCA-NOTE` (were `SCA-WEAK`, Low).
