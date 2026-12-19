# Changelog

## Unreleased

- `SignatureSector` has a hand-written `Debug` that prints the length and
  slot states instead of the raw sector bytes (up to 4096 octets); raised by
  reviewer-15. Unit test `debug_is_a_summary` added. Not run.
- The claim that version byte `0x03` denotes an ECDSA block is marked
  unverified pending a check against ESP-IDF `esp_secure_boot.h`.
- Changed (followup-03): `Slot` is now `#[non_exhaustive]` (reviewer-15).
  Downstream `match` expressions on it need a wildcard arm; the example,
  README snippet and `SignatureSector` doc snippet were updated. Tests only
  use `let … else`, `if let`, `matches!` and `==`, so they needed no change.
  Not compiled, tests not run.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `SignatureBlock`, `SignatureSector`, `Slot`, `crc32_iso_hdlc`, optional `sha2` key digest.
- Static review (reviewer-15, 2026-12-19): corrected the `sha2` 0.10 MSRV note in `Cargo.toml` and `docs/design.md` (it is edition 2018 with a README MSRV of 1.41; the earlier note said 1.72 and edition 2021). No code changes.
