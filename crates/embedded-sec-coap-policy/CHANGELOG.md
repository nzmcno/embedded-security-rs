# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Bounded CoAP-over-UDP parser (header, token, options with extended delta/length,
  payload marker rule), option registry (RFC 7252, 7641, 7959, 8613) and
  critical/unsafe/NoCacheKey derivation.
- `validate_message`, `assess_message` and `CoapMonitor` (counters, Observe accounting).
- Static review (reviewer-14): corrected a test derivation comment in `src/option.rs`.
