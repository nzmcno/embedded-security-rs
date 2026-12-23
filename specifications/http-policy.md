# Specification: embedded-sec-http-policy

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE (policy layer; optional WRAP of `httparse` for raw header blocks) |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-07 |
| Date | 2026-12-19 |

## Problem

Defensive assessment of an embedded web UI or API (on-device self-check, or an
offline analyser of captured response headers the operator is authorized to
inspect) needs findings about HTTP security headers and cookie attributes:
HSTS, CSP, X-Content-Type-Options, clickjacking protection, Referrer-Policy,
version disclosure, CORS wildcard with credentials, Set-Cookie attributes and
prefix rules, conflicting duplicates. It must be `no_std`, allocation-free and
bounded.

## Non-goals

- Sending requests, crawling, fuzzing or any active probing.
- A full CSP Level 3 parser (only a bounded tokenizer for the script/frame
  directives that matter for the findings below).
- Public-suffix-list lookups (Domain breadth is a label-count/host heuristic).
- HTTP/2 or HTTP/3 framing; header field decoding (HPACK/QPACK) is the caller's job.
- Body inspection, HTML parsing, cookie value interpretation.

## Evidence of gap

Checked 2026-12-19 via crates.io API. Negative results are not proof of absence.

| Crate | Version | URL | What it does | Missing | License |
|---|---|---|---|---|---|
| `httparse` | 1.10.1 | https://crates.io/crates/httparse | no_std HTTP/1.x request/response/header parser | parsing only, no policy → reused behind feature `httparse` | MIT OR Apache-2.0 |
| `content-security-policy` | 0.9.0 | https://crates.io/crates/content-security-policy | CSP Level 3 parser/validator | depends on `regex`, `url`, `once_cell`, `base64` (std); not embedded-friendly | MIT OR Apache-2.0 |
| `cookie` | 0.18.1 | https://crates.io/crates/cookie | cookie parsing/serialisation | depends on `time`; std-oriented; no security findings | MIT OR Apache-2.0 |
| `http-security-headers` | 0.6.2 | https://crates.io/crates/http-security-headers | generates headers as Tower/Actix middleware | emits, does not audit; `rust_version = 1.85` | MIT OR Apache-2.0 |
| `rune-csp` | 0.1.1 | https://crates.io/crates/rune-csp | CSP analysis | `rust_version = 1.88`, MIT only, 10 downloads, CSP only | MIT |
| `set-cookie-parser` | 0.1.1 | https://crates.io/crates/set-cookie-parser | Set-Cookie parsing | no policy, alloc assumed (not verified) | MIT OR Apache-2.0 |

Decision: **CREATE** the analysis layer; **WRAP** `httparse` 1.10.1 (API
verified against local source `~/.cargo/registry/src/*/httparse-1.10.1/src/lib.rs`:
`Response::new(&mut [Header])`, `Response::parse(&[u8]) -> Result<Status<usize>, Error>`,
`Header { name: &str, value: &[u8] }`, `EMPTY_HEADER`, `Error::TooManyHeaders`;
on `Status::Complete` the `headers` field is shrunk to the parsed headers).

## Public API (sketch)

```rust,ignore
pub struct HttpPolicy { require_hsts, min_hsts_max_age, require_hsts_include_subdomains,
    require_csp, require_nosniff, require_clickjacking_protection, flag_version_disclosure,
    require_cookie_secure, require_cookie_httponly, require_cookie_samesite,
    flag_cookie_missing_path }
pub struct ResponseContext<'a> { https: bool, host: Option<&'a [u8]> }
pub fn evaluate_headers<'a, I, const N: usize>(headers: I, ctx, policy, out: &mut Findings<N>) -> HeaderSummary
    where I: IntoIterator<Item = (&'a [u8], &'a [u8])>;
pub fn parse_set_cookie(value: &[u8]) -> Result<SetCookie<'_>, CookieError>;
pub fn parse_hsts(value: &[u8]) -> Result<Hsts, HstsError>;
#[cfg(feature = "httparse")]
pub fn evaluate_response_bytes<const N: usize>(raw, ctx, policy, out) -> Result<ResponseSummary, Error>;
```

## Input/output formats

Header names compared ASCII case-insensitively (RFC 9110 §5.1). Values are raw
bytes; space, tab, CR and LF are trimmed (WHATWG Fetch). Output: `Findings<N>` with
`Finding { kind: FindingKind, severity }`; cookie findings carry the cookie's ordinal
(never the cookie value).

## Invariants

- No panics, allocation or recursion. At most `MAX_HEADERS = 128` headers are
  examined (more → `TooManyHeaders` finding); values longer than
  `MAX_VALUE_LEN = 8192` are skipped with `OversizedHeader`.
- CSP: at most `MAX_CSP_POLICIES = 8` policies and `MAX_CSP_DIRECTIVES = 64`
  directives per policy, `MAX_CSP_SOURCES = 128` sources per directive.
  Multiple enforced policies are combined conservatively: a weakness is
  reported only if every enforced policy allows it (browsers enforce all).
- CSP: a directive with a non-ASCII byte is skipped (CSP3 §2.2.1). A nonce or
  hash source counts only if it matches the grammar of §2.3.1.
- CSP: script elements use `script-src-elem`, event handler attributes
  `script-src-attr`; both fall back to `script-src`, then `default-src`, and
  `eval()` uses only the last two (§6.8.3, §4.4.1). A nonce, a hash or
  `'strict-dynamic'` cancels `'unsafe-inline'` (§6.7.3.2). Several policies are
  combined separately for elements and for handlers.
- Framing: if an enforced policy has `frame-ancestors`, `X-Frame-Options` is
  not considered (CSP3 §6.4.2.2); a `frame-ancestors` that allows any host is
  no protection.
- HSTS: one malformed directive makes the field invalid (RFC 6797 §6.1).
- Cookies: a value without a name is a cookie (6265bis §5.6). An attribute
  with a value over 1024 bytes is ignored. More than 32 attributes give a
  `CookieTooComplex` finding.
- Cookie values are never stored in findings or `Debug` output.

## Resource limits

`Findings<N>`: ≈ 32 bytes × N (estimate; largest `FindingKind` variant holds two `u64`). Analyzer state ≈ 200 bytes on the
stack (borrowed slices + counters). `httparse` feature: one
`[httparse::Header; 64]` array on the stack ≈ 2 KiB on 64-bit hosts,
≈ 1 KiB on 32-bit targets (estimate).

## Error model

`evaluate_headers` cannot fail. `parse_set_cookie` → `CookieError`,
`parse_hsts` → `HstsError`, `evaluate_response_bytes` → `Error` (`Incomplete` plus one variant per `httparse::Error` kind)
with a crate-local mirror of `httparse::Error` (no foreign type in the public API).

## Dependencies / features

| Feature | Default | Effect |
|---|---|---|
| `httparse` | no | `httparse = { version = "1.10.1", default-features = false }`, enables `evaluate_response_bytes` |
| `alloc` / `std` | no | reserved |

## Licensing rationale

Independently authored from RFC 9110, RFC 6797, RFC 6265 (+ draft-ietf-httpbis-rfc6265bis
for prefixes and SameSite), W3C CSP Level 3, W3C Referrer Policy, WHATWG Fetch
(CORS), RFC 7034 (X-Frame-Options). Paraphrased, clause cited.

## Threat model

Header blocks are attacker-controlled. Risks: unbounded loops, panics on odd
bytes, leaking cookie values through findings/Debug, false negatives from
duplicate header tricks. Mitigations: bounded tokenizers, conflicting-duplicate
findings, first-value semantics for HSTS (RFC 6797 §8.1), no value retention.

## Synthetic examples

`Set-Cookie: sid=synthetic; Path=/; Secure; HttpOnly; SameSite=Lax`,
`Strict-Transport-Security: max-age=31536000; includeSubDomains`,
`Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'`.

## Acceptance cases

1. No security headers over HTTPS → HSTS, CSP, XCTO, clickjacking findings.
2. `max-age=300` → `HstsMaxAgeTooShort`; missing max-age → `HstsInvalid`.
3. `script-src 'unsafe-inline'` → finding; with a nonce source → none.
4. Two CSPs, only one with `'unsafe-eval'` → no eval finding.
5. `SameSite=None` without `Secure` → finding.
6. `__Host-x=1; Secure; Path=/; Domain=example.test` → prefix violation.
7. ACAO `*` + ACAC `true` → finding.
8. Two HSTS headers with different values → `DuplicateConflictingHeader`.
9. `Server: synthetic-httpd/1.2.3` → `VersionDisclosure`.
10. Property test: arbitrary header bytes never panic.
11. `X-Frame-Options: DENY` with `frame-ancestors *` → clickjacking finding.
12. `max-age=31536000; includeSubDomains=true` → `HstsInvalid`.
13. `script-src 'nonce-' 'unsafe-inline'` → `CspUnsafeInline`.
14. `Set-Cookie: value` → `CookieMalformed` and `CookieMissingSecure`.
15. `script-src 'self'; script-src-elem 'unsafe-inline'`, and the same with `script-src-attr` → `CspUnsafeInline`.

## Validation status

NOT_RUN.
