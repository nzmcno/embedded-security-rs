# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- OTA select entry decoding, ROM-semantics CRC-32, active entry, boot prediction with
  rollback handling, app layout cross-check, findings with stable codes, fuzz target.
- Independent static review: documentation of `VALID`, `initial_rewrite` and slots without a
  partition made precise; test for an unreachable OTA slot added. No behaviour change.
