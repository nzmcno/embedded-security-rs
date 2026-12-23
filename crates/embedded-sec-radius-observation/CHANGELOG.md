# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Framing of RFC 2865, extended types of RFC 6929, Microsoft vendor attributes of RFC 2548.
- `Summary` with presence, counts and the form of User-Name; no values.
- Findings with stable `RADIUS-*` codes, severities and the document behind each of them.
- After an independent review: `Code::direction` is `None` for Protocol-Error; corrected bases for misplaced passwords,
  repeated and invalid attributes, and EAP; more limits documented.
- Accounting-Request with EAP-Message no longer gives `RADIUS-EAP-NO-MA`, only `RADIUS-MISPLACED`.
