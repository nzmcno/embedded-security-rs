# Design

## Problem

Explainable, typed findings about HTTP response security headers and cookie
attributes, computed without heap and with bounded work on `no_std` targets.

## Non-goals

Requests, crawling, probing, full CSP evaluation, public-suffix lookups,
HTTP/2/3 framing, body/HTML inspection, cookie value interpretation.

## Evidence of gap (links, date checked)

See `../../../specifications/http-policy.md` (2026-12-19): `httparse`
(parser only; reused), `content-security-policy` (std, regex/url),
`cookie` (std, `time`), `http-security-headers` (emits headers, middleware),
`rune-csp` (rust-version 1.88, CSP only).

## Public API

- `evaluate_headers(iter of (&[u8], &[u8]), &ResponseContext, &HttpPolicy, &mut Findings<N>) -> HeaderSummary`
- `evaluate_response_bytes` (feature `httparse`) → `Result<ResponseSummary, Error>`
- `parse_hsts`, `parse_set_cookie`, `assess_policy`, `CspSummary`
- `HttpPolicy`, `ResponseContext`, `HeaderId`, `Finding`, `FindingKind`,
  `Severity`, `Findings<N>`, `Hsts`, `HstsError`, `SetCookie`, `SameSite`,
  `CookieError`, `PolicyAssessment`, `Error`, `MAX_*` constants.

## Input/output formats

Header names/values as raw bytes. Findings carry `HeaderId`s, numbers and
cookie ordinals only.

## Invariants

- Single pass over headers; single-valued headers keep only the first value
  (borrowed) plus a conflict flag; Set-Cookie evaluated immediately.
- All tokenizers bounded (constants above); no recursion; no indexing that can
  panic (`get`, `split`, slice patterns).
- Multiple enforced CSPs combined by intersection semantics.
- HSTS: first header only (RFC 6797 §8.1); ignored over HTTP.
- Referrer-Policy: last recognised token across all values wins.

## Resource limits (estimates)

See README. Stack-only; the `httparse` header buffer is the largest item.

## Error model

`evaluate_headers` is total. Value parsers return small `Copy` error enums
(`HstsError`, `CookieError`); the raw path returns `Error` (a mirror of
`httparse::Error` plus `Incomplete`). All implement `Display` and
`core::error::Error`.

## Dependencies and features

`httparse` (optional, no default features). No dependency on other packages in
this repository.

## Threat model

Attacker-controlled header blocks: oversized/numerous headers, odd bytes,
duplicate-header tricks, attempts to make findings leak cookie values.
Mitigations: limits, conflict detection, first-value semantics where browsers
use them, value-free findings and summaries. Findings describe configuration
risk only.

## Open questions

- Per-content-type defaults (HTML vs. API) as policy presets?
- Optional evaluation of `object-src`/`base-uri`?
- Bounded public-suffix subset for Domain checks?
