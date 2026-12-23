# embedded-sec-http-policy

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Analyse HTTP response security headers and `Set-Cookie` attributes against an
explicit `HttpPolicy`, producing typed, severity-ranked findings in a
fixed-capacity list. Built for authorized defensive checks of embedded web
UIs and APIs (on-device self-checks or offline analysis of response heads you
may inspect). It sends no requests, keeps no header values after analysis and
never records cookie values.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (library) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `httparse` | no | Adds `httparse` 1.10.1 (`default-features = false`) and `evaluate_response_bytes` for raw HTTP/1.x response heads |
| `alloc` | no | Reserved |
| `std` | no | Implies `alloc`; reserved |

## What is reported

| Area | Findings |
|---|---|
| HSTS (RFC 6797) | missing on HTTPS (High), invalid including any malformed directive (High), `max-age` too short, missing `includeSubDomains` (opt-in), sent over HTTP (Info) |
| CSP (bounded tokenizer) | missing / report-only only, no script restriction, `'unsafe-inline'` for script elements or event handler attributes (without a well-formed nonce or hash, or `'strict-dynamic'`), `'unsafe-eval'`, script sources that match any host (`*`, `https://*`, `http:`, `https:`, `ws:`, `wss:`) or `data:`, too complex |
| Other headers | `X-Content-Type-Options` missing/not `nosniff`; no `X-Frame-Options` or `frame-ancestors`, or a `frame-ancestors` that allows any host (it overrides `X-Frame-Options`); invalid XFO; `Referrer-Policy: unsafe-url`; `Server`/`X-Powered-By` version disclosure (advisory) |
| CORS | `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`; `null` origin |
| Cookies (RFC 6265 / 6265bis) | malformed (no cookie name), too many attributes, missing `Secure` (HTTPS), missing `HttpOnly`, `SameSite=None` without `Secure`, invalid/missing `SameSite`, `Domain` too broad or wider than host, missing `Path` (opt-in), `__Host-`/`__Secure-` prefix violations |
| Structure | duplicate / conflicting single-valued headers, too many headers, oversized values |

## Example

```rust,ignore
use embedded_sec_http_policy::{evaluate_headers, Findings, HttpPolicy, ResponseContext};

let headers: [(&[u8], &[u8]); 2] = [
    (b"Strict-Transport-Security", b"max-age=300"),
    (b"Set-Cookie", b"sid=synthetic; Path=/; HttpOnly"),
];
let mut findings = Findings::<16>::new();
let summary = evaluate_headers(
    headers.iter().copied(),
    &ResponseContext::new(true, Some(&b"device.example.test"[..])),
    &HttpPolicy::recommended(),
    &mut findings,
);
for f in findings.iter() { /* f.kind, f.severity, f.to_string() */ }
```

With `httparse`: `evaluate_response_bytes(raw_head, &ctx, &policy, &mut findings)`.
See `examples/audit_headers.rs`.

## Resource use (estimates, not measurements)

- `Findings<N>`: ≈ 32 bytes × N + 16 bytes (largest `FindingKind` variant holds two `u64`).
- Analyzer state: ≈ 200 bytes of locals (borrowed slices and counters); no heap.
- `httparse` feature: a `[httparse::Header; 64]` array on the stack (≈ 1 KiB
  on 32-bit targets, ≈ 2 KiB on 64-bit hosts).
- Work: at most `MAX_HEADERS` (128) fields, values ≤ `MAX_VALUE_LEN` (8192)
  bytes, CSP ≤ 8 policies × 64 directives × 128 sources, cookies ≤ 32
  attributes, HSTS ≤ 16 directives; each scan is linear.

## Limitations and unsupported cases

- Not a full CSP parser: only `script-src`, `script-src-elem`,
  `script-src-attr`, `default-src` and `frame-ancestors`. `worker-src`,
  `object-src`, `base-uri`, `require-trusted-types-for`, `'unsafe-hashes'`,
  `'wasm-unsafe-eval'`, `'trusted-types-eval'` and the hosts in host-sources are
  not evaluated.
- Browsers without `script-src-elem`/`-attr` use `script-src` instead. The crate
  judges the policy as CSP Level 3 does.
- If a limit is hit, the analysis may report too much (skipped policies) or
  too little (skipped directives, sources or cookie attributes). Treat
  `CspTooComplex`, `CookieTooComplex`, `TooManyHeaders` and `OversizedHeader`
  as an incomplete result. A skipped `OversizedHeader` value is not counted:
  a second HSTS header is then judged as if it were the first, and the
  ordinals of later cookies shift by one.
- User agents do not store HSTS for a host given as an IP address (RFC 6797
  §8.1.1). A valid header gives no protection to a device opened by IP
  address; the crate does not report this.
- Header values are treated as opaque bytes; obsolete line folding must be
  undone by the caller (or by `httparse`). A name that starts with white space
  is a continuation line and is not examined.
- `Domain` breadth uses a label-count heuristic and the optional response host;
  no public-suffix list.
- Version disclosure is a heuristic (any ASCII digit in `Server`/`X-Powered-By`).
- Response context matters: findings assume an HTML-serving UI by default
  (relax `require_csp` / `require_clickjacking_protection` for JSON APIs).
- HTTP/2 and HTTP/3 field decoding is out of scope; pass decoded pairs.
- Cookie prefixes are matched case-insensitively (stricter than early drafts).

## Reused crates vs. new code

- Reused: `httparse` 1.10.1 (optional) for HTTP/1.x response-head parsing.
- New: the policy analyzer, HSTS/Set-Cookie parsers and the bounded CSP
  tokenizer. Existing CSP/cookie crates (`content-security-policy`, `cookie`)
  are std-oriented; see `../../specifications/http-policy.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
