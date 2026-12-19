# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `evaluate_headers` single-pass analyzer with `HttpPolicy`, `ResponseContext` and fixed-capacity `Findings<N>`.
- `parse_hsts`, `parse_set_cookie`, bounded CSP tokenizer (`assess_policy`, `CspSummary`).
- Optional `httparse` feature: `evaluate_response_bytes` for raw HTTP/1.x response heads.
