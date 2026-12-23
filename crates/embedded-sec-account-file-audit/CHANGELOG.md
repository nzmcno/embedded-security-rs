# Changelog

## 0.1.0 — unreleased

- Initial experimental source: line and record reading after musl 1.2.6, reduction of password fields to a state, findings for accounts, passwords, groups and damaged lines, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review: DES hashes that look locked but are valid in musl, limits of musl for bcrypt cost and `rounds=`, `AFA-PW-UNRECOGNISED` and `AFA-NAME-EMPTY` High in `passwd`, corrected statements about musl, Dropbear and OWASP.
