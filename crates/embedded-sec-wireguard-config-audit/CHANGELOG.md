# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of `wg` and `wg-quick` configuration texts and of typed settings, status-only handling of private and preshared keys, precedence of `AllowedIPs` between peers, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent review: new finding `WGA-INTERFACE-MISSING` for a text for `wg` with peers only; hooks in a text for `wg` no longer lower `WGA-PRIVATE-KEY-MISSING`.
