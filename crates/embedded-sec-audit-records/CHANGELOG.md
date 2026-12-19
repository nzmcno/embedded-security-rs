# Changelog

## Unreleased

- Changed (followup-03): `chain::ChainError` is now `#[non_exhaustive]`. Its
  `index` and `kind` fields stay public and readable; code outside the crate
  can no longer build it with a struct literal or destructure it without
  `..`. Not compiled, tests not run.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `Record`, `RecordLog<N>` (overwrite-oldest / reject-new), JSON Lines export with
  sensitivity redaction, binary format v1 (encode/decode/frames), optional SHA-256
  hash chain (`hash-chain` feature, `sha2 = "0.10"`, API verified against 0.10.9).
