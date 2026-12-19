# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Validated 7-bit/10-bit addresses with UM10204 §3.1.12 reserved-class classification.
- Bounded, sorted `Inventory<N>` of device records with caller-supplied identification checks.
- Optional `embedded-hal` 1.0 adapter: allowlist-gated, budgeted presence check (`probe`, `scan`) with typed fault mapping; full sweep only with an explicit risk acknowledgement.
