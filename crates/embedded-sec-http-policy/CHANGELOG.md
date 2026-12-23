# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `evaluate_headers` single-pass analyzer with `HttpPolicy`, `ResponseContext` and fixed-capacity `Findings<N>`.
- `parse_hsts`, `parse_set_cookie`, bounded CSP tokenizer (`assess_policy`, `CspSummary`).
- Optional `httparse` feature: `evaluate_response_bytes` for raw HTTP/1.x response heads.
- Read values as browsers do (reviewer-39):
  - `ClickjackingProtectionMissing` if `frame-ancestors` allows any host, also with `X-Frame-Options`; new field `restricts_framing`.
  - A malformed nonce or hash no longer cancels `'unsafe-inline'`; a directive with a non-ASCII byte is skipped; `https://*`, `*:443`, `ws:` and `wss:` are broad sources.
  - `HstsError::MalformedDirective`: one malformed directive voids the HSTS field.
  - `parse_set_cookie` accepts a value without a name, and the analyzer judges its attributes; attributes with values over 1024 bytes are ignored; new `FindingKind::CookieTooComplex`.
  - `script-src-elem` and `script-src-attr` are evaluated, with the new field `allows_inline_handlers`; `'strict-dynamic'` cancels `'unsafe-inline'` (coordinator).
  - Form feed is no longer trimmed from values; a header name with leading white space is not recognised.
