# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `Record`, `RecordLog<N>` (overwrite-oldest / reject-new), JSON Lines export with
  sensitivity redaction, binary format v1 (encode/decode/frames), optional SHA-256
  hash chain (`hash-chain` feature, `sha2 = "0.10"`, API verified against 0.10.9).
