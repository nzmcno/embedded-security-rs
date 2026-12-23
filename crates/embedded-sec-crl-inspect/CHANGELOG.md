# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `parse_crl`: bounded DER walker for RFC 5280 §5 CRLs, with an iterator over revoked entries.
- `Crl::lookup`: revocation lookup whose answer carries its caveats, including indirect CRLs.
- `assess`: 24 findings with stable codes.
