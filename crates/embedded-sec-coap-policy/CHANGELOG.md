# Changelog

## Unreleased

- followup-03 (reviewer-14 open item): repeated non-repeatable or wrong-length
  **elective** options are now treated like unrecognized elective options
  (RFC 7252 §5.4.5, §5.4.3, §5.4.1) by default: recorded as the new Info-level
  `FindingKind::IgnoredElectiveOption(Violation)` instead of a
  `ProtocolViolation`, and not counted as violations. **Behaviour change** for
  `validate_message` and `CoapMonitor`.
- New `CoapPolicy::strict_elective_options` field (default `false`) and
  `CoapPolicy::with_strict_elective_options` builder restore the previous strict
  reporting; new `validate_message_with_policy`; new
  `Counters::ignored_elective_options`.
- Critical options are unchanged (always violations).
- Not compiled, tests not run.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Bounded CoAP-over-UDP parser (header, token, options with extended delta/length,
  payload marker rule), option registry (RFC 7252, 7641, 7959, 8613) and
  critical/unsafe/NoCacheKey derivation.
- `validate_message`, `assess_message` and `CoapMonitor` (counters, Observe accounting).
- Static review (reviewer-14): corrected a test derivation comment in `src/option.rs`.
