# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --features httparse
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features httparse --target thumbv7em-none-eabihf
cargo +esp build --features httparse --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --all-features
cd fuzz && cargo +nightly fuzz run header_values -- -max_total_time=600
cd fuzz && cargo +nightly fuzz run raw_response -- -max_total_time=600
```

## Hardware validation plan

Pure data crate. On ESP32-S3: analyse the response head served by an on-device HTTP server (self-check), measure stack (notably the 64-entry `httparse` header array) and time per response.

## Authored tests

- Unit: byte helpers; header-name classification; HSTS parsing (typical, quoted, saturation, missing/invalid/duplicate/too many directives); CSP tokenizer (script-src vs default-src, nonce/hash, strict-dynamic, wildcard/scheme sources, first-directive-wins, multi-policy intersection, limits); Set-Cookie parsing (full, minimal, case, last-wins, invalid SameSite, relative Path, empty Domain, `=` in value, errors, attribute limit, label counting); findings capacity and Display; referrer tokens; duplicate slot; raw parsing (feature).
- `tests/headers.rs`: hardened response clean; empty HTTPS/HTTP baselines; HSTS variants and duplicates; CSP weaknesses, report-only, multi-policy; frame-ancestors vs XFO; nosniff; referrer last-token rule across values and headers; version disclosure on/off; CORS; cookie Secure/HttpOnly/SameSite/malformed; HTTP context; Domain scope; prefixes; optional cookie policies; header limit (max, max+5); value length (max, max+1); no cookie value in output.
- `tests/raw_response.rs` (feature `httparse`): complete and partial heads.
- `tests/never_panics.rs`: proptest on value parsers and the analyzer with arbitrary names/values/host.
- `fuzz/`: `header_values` (line-split analyzer + parsers), `raw_response` (httparse path).

## Static review (independent)

Reviewer: reviewer-17. Date: 2026-12-19. Method: reading only; nothing was compiled or executed (Validation stays NOT_RUN).

Checked:
- Every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`.
- `httparse` 1.10.1 API against local registry source (`src/lib.rs`): `pub const EMPTY_HEADER: Header<'static>`, `Response::new(&'h mut [Header<'b>])`, `Response::parse(&mut self, &'b [u8]) -> Result<usize>` where `httparse::Result<T> = Result<Status<T>, Error>`, `Status::{Complete, Partial}`, public fields `code: Option<u16>` and `headers: &'h mut [Header<'b>]`, `Header { name: &str, value: &[u8] }`. `httparse::Error` has exactly seven variants and is not `#[non_exhaustive]`, so `map_error` is exhaustive. Edition 2018, no `rust-version`, `default = ["std"]` (disabled here).
- Byte-string tuple coercion in `tests/headers.rs` (`run(&[(b"..", b"...")], ..)`, `const GOOD: &[Pair<'static>]`): every such literal has an expected type (`&[(&[u8], &[u8])]` from the parameter or const annotation), which propagates through `&[..]` into each tuple field, so each `&[u8; N]` is coerced to `&[u8]` (Reference, "Coercion sites": array elements and tuple fields). This is the same pattern as typed test-vector tables (`let t: &[(&[u8], &str)] = &[(b"", ""), (b"f", "Zg==")]`). It would fail only without an expected type (for example `let x = [(b"a", b"bc"), (b"de", b"f")];` or `vec![..]`), which does not occur here. Left unchanged; if a compiler disagrees, the fix is `&b"..."[..]` per field.
- MSRV 1.81 APIs: `<[u8]>::trim_ascii` (1.80), `eq_ignore_ascii_case`, `strip_prefix`/`strip_suffix` on slices, `is_some_and` (1.70), let-else (1.65), `core::error::Error` (1.81).
- No input-reachable indexing; all loops bounded (`MAX_HEADERS`, `MAX_VALUE_LEN`, `MAX_CSP_*`, `MAX_COOKIE_ATTRIBUTES`, `MAX_HSTS_DIRECTIVES`). The fuzz harness's own slicing is in-bounds.
- Expected values traced (for example the HSTS "too many directives" input has 17 directives; header limit 128 vs 133; `Set-Cookie` attribute limit 33 + `Secure`; cookie ordinals in the multi-cookie test).

Fixes made: none (no definite error found).

Open issues (non-blocking):
- None blocking. Cookie-prefix matching is case-insensitive by design (documented).

Compile confidence (estimate, not a compilation result): high.

## Parser differential review (reviewer-39, 2026-12-23)

Method: reading only; nothing was compiled or executed. Compared with CSP Level 3, WHATWG Fetch and HTML (section 7.7, `X-Frame-Options`), RFC 6797, draft-ietf-httpbis-rfc6265bis-22, Referrer Policy, and Chromium's `http_security_headers.cc`, `parsed_cookie.cc` and `http_util.cc`.

Fixed, each with a test. In every case the crate reported less than browsers allow:

- `frame-ancestors *` counted as clickjacking protection, also next to `X-Frame-Options: DENY`, which browsers then ignore.
- `'nonce-'` and other malformed nonce or hash sources cancelled `'unsafe-inline'`.
- A CSP directive with a non-ASCII byte counted, although browsers skip it.
- `https://*`, `*:443`, `ws:` and `wss:` were not seen as broad script sources.
- HSTS: `includeSubDomains=true`, and a `max-age` inside another directive's quoted string, were accepted.
- `Set-Cookie: value` (no name) was called ignored, and its missing `Secure` and `HttpOnly` were not reported.
- `Secure=<more than 1024 bytes>` counted as `Secure`. Attributes after the 32nd were dropped without a finding.
- `nosniff` followed by a form feed was accepted; a header name with leading white space counted as a header.

No false negative found in: repeated or combined `X-Frame-Options`, `X-Content-Type-Options`, CORS and Referrer-Policy values; first-header rule for HSTS; prefix matching; last-wins cookie attributes.

Open: `script-src-elem`/`-attr` (since closed, see below), HSTS on IP-address hosts, skipped oversized values (README, Limitations). Details: `reports/reviewer-39.md`.

Compile confidence (estimate, not a compilation result): high.

## Change after the review (coordinator, 2026-12-23)

`script-src-elem` and `script-src-attr` are evaluated as CSP Level 3 prescribes (sections 6.7.3.2, 6.8.2 and 6.8.3): script elements use `script-src-elem`, event handler attributes `script-src-attr`, and both fall back to `script-src`, then `default-src`; `eval()` uses only the last two. Before, `script-src 'self'; script-src-elem * 'unsafe-inline'` gave no script finding. `'strict-dynamic'` now cancels `'unsafe-inline'`, which was reported needlessly. With several policies, the two kinds of inline script are combined separately.

Written from the published text of the specification. Not compiled, tests not run. Reviewed by reviewer-46, see below.

## Review of later changes (independent)

Reviewer: reviewer-46. Date: 2026-12-23. Commit: d06b87c6. Method: reading only; nothing was compiled or run. Validation stays **NOT_RUN**.

Checked against the published text of CSP Level 3, RFC 6797, draft-ietf-httpbis-rfc6265bis-22 and Chromium's CSP, HSTS and cookie sources:

- Fallback of `script-src-elem`, `script-src-attr` and `eval()`; first of repeated directives; `'unsafe-inline'` cancelled by a nonce, a hash or `'strict-dynamic'`; `'unsafe-hashes'` does not allow all inline script; several policies in one or several headers.
- HSTS grammar and first-header rule; cookies without a name, the 1024-byte attribute limit, last-wins attributes, prefixes.
- Expected values of the changed tests.

No code error found. No input found that browsers treat as weaker than the crate reports, apart from the limits in the README.

Fixed (documentation): README and specification did not describe the separate evaluation of script elements and event handlers, nor `'strict-dynamic'`. README now names `'wasm-unsafe-eval'` and `'trusted-types-eval'` as not evaluated.

Open, extra findings only:

- `script-src https:` and `script-src data:` in two policies are reported as broad, although together they allow neither.
- `ws:` and `wss:` match `http(s)` URLs in the specification (§6.7.2.9), but not in Chromium.
- Chromium accepts `includeSubDomains=` with an empty value; the crate reports `HstsInvalid`, as RFC 6797 does.

Compile confidence (estimate, not a compilation result): high.
