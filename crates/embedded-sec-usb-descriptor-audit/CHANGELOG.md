# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Descriptor iterator with typed views (device, configuration, interface, endpoint, IAD, string header, BOS header).
- `audit_device` / `audit_configuration` with chapter 9 structure checks and policy review findings (keyboard + storage/CDC, vendor-specific, DFU, allowlist).
- Static review (reviewer-20, 2026-12-19): no definite errors found; one test variable type annotated. No functional change.
