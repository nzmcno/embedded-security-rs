# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `parse_crl`: bounded DER walker for RFC 5280 §5 CRLs, with an iterator over revoked entries.
- `Crl::lookup`: revocation lookup whose answer carries its caveats, including indirect CRLs.
- `assess`: 26 findings with stable codes.
- Independent review: `Caveat::SerialSignMismatch` for serials that differ only by a forgotten sign octet; `CRL-VERSION-1` replaces the missing-extension findings for v1 CRLs; `lookup` stays linear with long inherited issuer names; the duplicate check budget charges for the size of each decoded entry.
- `CRL-SIGNATURE-HASH-UNKNOWN` (Info) for RSASSA-PSS and unknown signature algorithms, which gave no finding before.
