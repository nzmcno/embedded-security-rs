# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `parse_certificate`: bounded DER walker for RFC 5280 certificates producing a fixed-size `CertificateSummary`.
- Optional `fingerprint` feature (RustCrypto `sha2` 0.10.9) for SHA-256 fingerprints.
