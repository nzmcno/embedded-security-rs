# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `SignatureBlock`, `SignatureSector`, `Slot`, `crc32_iso_hdlc`, optional `sha2` key digest.
- Static review (reviewer-15, 2026-12-19): corrected the `sha2` 0.10 MSRV note in `Cargo.toml` and `docs/design.md` (it is edition 2018 with a README MSRV of 1.41; the earlier note said 1.72 and edition 2021). No code changes.
