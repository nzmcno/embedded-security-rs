# Changelog

## Unreleased

- **Behaviour change:** `parse_rfc5424` (and `normalize`) reject a well-formed RFC 5424
  VERSION other than `1` with the new `ParseError::UnsupportedVersion` (RFC 5424 §6.2.2
  defines only version 1). Opt in with `Limits::allow_unknown_rfc5424_version` /
  `Limits::with_unknown_rfc5424_version(true)`.
- An unescaped `]` inside an RFC 5424 PARAM-VALUE (RFC 5424 §6.3.3) is still accepted by
  default, but is now reported by `StructuredData::has_unescaped_bracket()`. The new
  `Limits::strict_sd_param_escapes` / `Limits::with_strict_sd_param_escapes(true)`
  rejects it with `ParseError::InvalidStructuredData`.
- `Limits::new` keeps its signature; both new flags default to `false`.
- Unit, integration, proptest and fuzz coverage added for both options (authored, not run).

## 0.1.0 — unreleased

- Initial experimental source: RFC 5424, RFC 3164 (heuristic), ESP-IDF and logfmt
  parsers; RFC 3339 subset with Hinnant `days_from_civil`; `NormalizedRecord`;
  redacting JSON Lines export. Not compiled, tests not run, hardware compatibility unverified.
