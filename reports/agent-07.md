# Report agent-07

Date: 2026-12-19. Phase: authoring only. Nothing was compiled or executed (no cargo, rustc or scripts), and no git state was changed. Validation: NOT_RUN.

## Capabilities

| Capability | Decision | Package | Files | Status |
|---|---|---|---|---|
| certificate-summary (P0) | CREATE (in-crate DER walker) | crates/embedded-sec-certificate-summary | 26 | STATIC_REVIEWED |
| tls-policy (P0) | CREATE | crates/embedded-sec-tls-policy | 27 | STATIC_REVIEWED |
| http-policy (P0) | CREATE + WRAP `httparse` (optional) | crates/embedded-sec-http-policy | 30 | STATIC_REVIEWED |

Specifications were written before the code: `specifications/{certificate-summary,tls-policy,http-policy}.md`. Task records: `tasks/{certificate-summary,tls-policy,http-policy}.md`.

## Research summary (2026-12-19; negative search results are not proof of absence)

- X.509:
  - `x509-cert` 0.3.2 declares rust-version 1.87 and edition 2024. 0.2.5 has MSRV 1.65 but needs alloc.
  - `der` 0.8.3 declares 1.85.
  - `x509-parser` 0.18.1 depends on std.
  - `rustls-webpki` 0.103.x is ISC and performs path validation only; it exposes no metadata summary.
  - `x509-certificate` is MPL-2.0; `littlecore-der` declares 1.99; `torajs-x509` declares 1.88.
  - Result: a bounded DER walker is written in-crate. The decision is recorded in the spec.
- TLS:
  - `check-tls-suites` is a std CLI; `testls-data` declares 1.97; `iana-gen-shared` provides tables only.
  - None evaluates a policy on `no_std`.
  - The IANA cipher-suite, supported-group and signature-scheme CSVs (including the Recommended column) were checked on 2026-12-19.
- HTTP:
  - `httparse` 1.10.1 (MIT OR Apache-2.0, `no_std` with default features off) is reused for raw response heads.
  - `content-security-policy` 0.9 depends on std, regex and url. `cookie` 0.18 depends on std and `time`.
  - `http-security-headers` 0.6.2 emits headers (middleware) and declares 1.85.
  - `rune-csp` declares 1.88 and covers CSP only. `set-cookie-parser` only parses.
- MSRV rule from the coordinator: `sha2 = "0.10.9"` (0.10-era `Sha256::digest`). No x509-cert, der or spki dependency. proptest stays a dev-dependency only.

## Static self-review (mandatory)

I re-read every file as a reviewer and as a compiler. Findings and fixes:

1. `certificate-summary/src/der.rs`: changed the slice pattern to `Some((&0, tail))` so it matches `split_first()` returning `(&u8, &[u8])`.
2. `certificate-summary/src/time.rs`: parenthesised the `if` expression before `/ 400`. As originally written, it would have parsed as `if … else { (y - 399) / 400 }`.
3. `certificate-summary/src/summary.rs`: replaced `map_or(false, …)` with `is_some_and` (stable since 1.70, fine for MSRV 1.81). Removed an unnecessary `[[example]]` block from Cargo.toml.
4. `http-policy/src/error.rs`: the intra-doc links pointed to items gated behind the `httparse` feature (`evaluate_response_bytes`, `MAX_RAW_HEADERS`). They would have been broken rustdoc links without the feature, so they are now plain code spans. Also added the module doc.
5. `http-policy/README.md`: the example passed `Some(b"…")`, which is `Option<&[u8; N]>` and does not coerce to `Option<&[u8]>`. Changed to `Some(&b"…"[..])`. The fuzz target got the same fix.
6. Size estimates were corrected to about 32 bytes per `Option<Finding>`:
   - The largest `FindingKind` variant holds two `u64` (`HstsMaxAgeTooShort`, `ValidityTooLong`).
   - Fixed in the tls-policy spec, the http-policy spec (which said about 8 bytes), the http README and the `finding.rs` docs.
7. Spec drift in http-policy: added `require_nosniff`, renamed `HttpFinding` to `Finding`, and described `Error` as flat variants mirroring `httparse::Error`.
8. Panic scan of library (non-test) code:
   - There is no `unwrap`, `expect` or `panic!`, and no indexing on input-derived offsets.
   - Remaining plain arithmetic is either bounded by validated input (documented inline: `time.rs` calendar math, `parse_unsigned` limited to 8 octets, key-usage shift ≤ 15) or done in `i128` (validity length).
   - Every loop is bounded by a `MAX_*` constant or by input length.
9. MSRV-sensitive APIs used:
   - `<[u8]>::trim_ascii` (1.80), `core::error::Error` (1.81), let-else (1.65).
   - `is_some_and` (1.70), slice `strip_prefix` / `strip_suffix` (1.51).
   - No let-chains, no `is_none_or`, no `use<>`, no `LazyLock`.
10. Name consistency: every name imported in tests, examples and fuzz targets was checked against the `lib.rs` re-exports. Every function or constant named in the READMEs and design docs was checked against `src`. No mismatches remain.
11. `match` over the `httparse::Error` variants is exhaustive. That enum is not `#[non_exhaustive]` in 1.10.1 (checked in local source).

Residual compile-risk spots to check first when validation runs:

- Array-literal coercion of `(b"…", b"…")` tuples with different literal lengths to `&[(&[u8], &[u8])]` in `http-policy/tests/headers.rs`. The rules for coercion sites in tuples say this works.
- `impl Iterator<Item = &Finding> + '_` returned from `Findings::iter`.
- proptest configured with `default-features = false, features = ["std"]`.

## Unresolved issues / assumptions

- **tls-policy validity default:** the maximum leaf validity defaults to 398 days. The CA/B Forum Baseline Requirements are phasing in shorter limits, and the current value was not verified.
- **tls-policy coverage:**
  - The cipher-suite table is a curated subset (86 entries); everything else maps to `Unknown`.
  - IP-address SAN matching is not implemented; IP-literal references produce an `IpIdentityNotChecked` finding.
- **certificate-summary:**
  - Accepts some BER leniencies: any non-zero BOOLEAN value, and some non-minimal INTEGER encodings.
  - Names are summarised, not fully decoded (the last CN wins).
  - OID encodings were hand-derived and need checking against the RFC text.
- **http-policy:**
  - The CSP analysis is a simplified tokenizer that looks only at `script-src`, `default-src` and `frame-ancestors`.
  - No public-suffix list is used; Domain breadth is judged by a label-count heuristic plus the response host.
  - Version disclosure is a digit heuristic.
  - Cookie prefixes are matched case-insensitively.
- **Dependency metadata:**
  - proptest declares rust-version 1.88 (dev and host only).
  - Licences for proptest and libfuzzer-sys come from crates.io metadata.
- **Testing:** all tests were written but none were run.
