# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `evaluate_session` / `evaluate_certificate` with `TlsPolicy` and fixed-capacity `Findings<N>`.
- Cipher suite, named group and signature scheme classification tables (IANA registries checked 2026-12-19).
- RFC 6125 / RFC 9525 style DNS-ID matching (`hostname_matches`).
- `SignatureHashNotEvaluated` (Info) for certificates signed with RSASSA-PSS, which gave no finding before.
