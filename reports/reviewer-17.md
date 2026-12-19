# reviewer-17 — independent static review (wave 6)

Date: 2026-12-19. Method: reading only. No cargo, rustc, rustfmt, tests,
examples or scripts were run; no state-changing git commands. Every
"compiles" judgement below is an **estimate**, not a compilation result.

Assigned crates: `embedded-sec-certificate-summary`, `embedded-sec-tls-policy`,
`embedded-sec-http-policy`. Each crate's `docs/validation.md` got a
"Static review (independent)" section.

## embedded-sec-certificate-summary

Read: `Cargo.toml`, `src/{lib,error,der,oid,time,bounded,summary,parse}.rs`,
`tests/{parse,never_panics}.rs`, `tests/common/mod.rs`, `examples/summarize.rs`,
`fuzz/Cargo.toml`, `fuzz/fuzz_targets/parse_certificate.rs`, `README.md`,
`docs/{design,validation}.md`, `THIRD_PARTY_NOTICES.md`.

Definite errors fixed: **0**.

What I checked and found correct:
- `src/der.rs:69-101` length decoding: definite lengths only (`0x80` → `IndefiniteLength`),
  at most 4 long-form octets (also rejects reserved `0xFF`), a leading zero octet or a
  long-form value `< 0x80` → `NonMinimalLength`, `u32` accumulator with checked arithmetic.
  `read_any` (`:126-142`) rejects high-tag-number form, slices with `split_at_checked`/`get`.
  Tag classes: universal, context-specific primitive and constructed tags are handled
  explicitly in `parse.rs`. There is no recursion, and nested structures use explicit
  nested `Reader`s. Every loop is bounded by input length and a `MAX_*` constant.
- `src/oid.rs`: I recomputed all OID content octets by hand. sha256WithRSA
  `2A 86 48 86 F7 0D 01 01 0B`, rsaEncryption `…01 01 01`, id-ecPublicKey
  `2A 86 48 CE 3D 02 01`, prime256v1 `2A 86 48 CE 3D 03 01 07`, CN `55 04 03`,
  SAN `55 1D 11`, basicConstraints `55 1D 13`, keyUsage `55 1D 0F`, EKU `55 1D 25`,
  plus PSS, DSA (`10040` = `0xCE 0x38`), ECDSA-SHA*, Ed25519/448, P-384/P-521/secp256k1,
  and anyEKU/id-kp-*. All are correct. The test helper OIDs in `tests/common/mod.rs` match.
- `src/time.rs`: the UTCTime pivot is `>= 50` → 19xx and otherwise 20xx. GeneralizedTime
  requires 15 octets with `Z` and no fractions. In `days_from_civil`,
  `(m + 9) % 12` is the March-based index, and I traced 1970-01-01 to 0. Recomputed
  test constants: 946_684_800, −631_152_000, 2_524_607_999, 1_735_689_600,
  1_767_225_600, 2_524_608_000.
- `sha2` 0.10.9 (local registry): `pub use digest::{self, Digest}`, `Sha256` alias,
  `Digest::digest(impl AsRef<[u8]>)`, `GenericArray::as_slice`. It is no_std with
  `default-features = false`. Local `sha2` 0.11.x declares rust-version 1.88, which
  confirms the 0.10 pin.
- Recomputed test derivations: RSA modulus bits 16/1/0; keyUsage `0x86` → bits 0,5,6,
  `0x00 0x80` → bit 8, leaf `0xA0` → bits 0,2; SAN length 0x17; EKU length 0x0A;
  RSA-2048 SPKI builder (257-byte INTEGER → 2048 bits); long-CN `Name` stays under 128 bytes.
- Coercions in `tests/common/mod.rs` (`seq(&[&vec, slice])`, `Some(&NULL)` to
  `Option<&[u8]>`, `san_dns(&[b"..", b"...."])`) all have expected types, so they coerce.
- MSRV: `split_at_checked` (1.80), `is_some_and` (1.70), let-else (1.65),
  `core::error::Error` (1.81). `std::` appears only under `cfg(test)`.

Open issues (none blocking):
- BER leniencies (any non-zero TRUE, redundant INTEGER sign octet) are accepted silently.
  They are documented in the README.
- I did not re-verify the MSRV of `sha2`'s transitive dependencies.
- Possible clippy style lints under `-D warnings`. These are not compile errors.

Compile confidence (estimate): **high**.

## embedded-sec-tls-policy

Read: `Cargo.toml`, `src/{lib,error,policy,protocol,cipher,group,sigscheme,hostname,facts,finding,evaluate}.rs`,
`tests/{session,certificate,never_panics}.rs`, `examples/assess_session.rs`,
`README.md`, `docs/{design,validation}.md`, `THIRD_PARTY_NOTICES.md`.

Definite errors fixed: **0**.

What I checked and found correct:
- IANA data, checked against the live CSVs fetched on 2026-12-19:
  - Cipher suites: I spot-checked 25 code points and their Recommended values. All
    match, including TLS_AES_128_GCM_SHA256 0x1301 Y,
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 0xC02F Y, TLS_RSA_WITH_RC4_128_SHA 0x0005 D,
    TLS_RSA_WITH_3DES_EDE_CBC_SHA 0x000A D, TLS_NULL_WITH_NULL_NULL 0x0000 N,
    DHE suites D, and CCM/CCM_8 N.
  - Supported Groups: the full table (46 entries) matches, names and Y/N/D.
  - SignatureScheme: the table matches, including the "Reserved for backward
    compatibility" TLS 1.2 pairs.
  - Codes absent from the table (0x0010, 0x00FE, 0x1306, 0xFFFF, 0xC031) are not
    in the table, as the tests assume.
- All tables are strictly sorted, which `binary_search_by_key` requires.
- `src/hostname.rs`: the RFC 6125/9525 wildcard rules are implemented as documented.
  The wildcard must be the complete left-most label, must be followed by at least two
  further labels, and never spans dots. Partial or non-left-most `*` matches nothing,
  input must be ASCII, and length is limited to 253. Test strings recomputed:
  125 labels joined with `.` plus `.test` is 254 octets.
- `FindingKind::severity` and `description` cover all 41 variants. Const fns, the
  `[None; N]` repeat and the derives on `Findings<N>` are fine.
- The integration-test expectations hold when traced through the code. Examples:
  SSL3 + 0x0003 gives 5 findings (1 stored, 4 dropped); 0xC0AE is clean unless
  `flag_not_recommended` is set; the 398/399-day boundary holds; i64 extremes stay
  safe through `saturating_*` and `i128`.

Open issues: none blocking. The IANA Recommended column changes over time; re-diff
before release (this is already in `docs/validation.md`).

Compile confidence (estimate): **high**.

## embedded-sec-http-policy

Read: `Cargo.toml`, `src/{lib,error,bytes,header,policy,hsts,cookie,csp,finding,analyze,raw}.rs`,
`tests/{headers,raw_response,never_panics}.rs`, `examples/audit_headers.rs`,
`fuzz/Cargo.toml`, `fuzz/fuzz_targets/{header_values,raw_response}.rs`, `README.md`,
`docs/{design,validation}.md`, `THIRD_PARTY_NOTICES.md`.

Definite errors fixed: **0**.

- **The brief's compile-risk note does not apply here; left unchanged.**
  `tests/headers.rs` uses tuple byte-string literals only where the expected type is
  known: `const GOOD: &[Pair<'static>] = &[..]` (line 21) and arguments to
  `run(pairs: &[Pair<'_>], ..)` / `run_with(..)` (for example lines 59, 85-89, 104, 173-175,
  190-196). In these positions rustc passes the element type `(&[u8], &[u8])` into each
  array element and then into each tuple field. Array elements and tuple fields are
  coercion sites, so every `&[u8; N]` (and `&Vec<u8>` at lines 264 and 269) coerces to
  `&[u8]`. This is the same pattern as typed test-vector tables such as
  `let t: &[(&[u8], &str)] = &[(b"", ""), (b"f", "Zg==")];`. The failure the note
  describes happens only without an expected type, for example
  `let x = [(b"a", b"bc"), (b"de", b"f")];` or `vec![..]`. Neither form appears in the
  crate (the example and README use an explicitly typed `[(&[u8], &[u8]); N]`). If a
  compiler disagrees, the fix is mechanical: `&b"..."[..]` per field.
- `httparse` 1.10.1 API, checked against the local registry `src/lib.rs`:
  - `EMPTY_HEADER: Header<'static>` (line 752).
  - `Response::new(&'h mut [Header<'b>])` (line 620).
  - `Response::parse(&mut self, &'b [u8]) -> Result<usize>`, with
    `Result<T> = result::Result<Status<T>, Error>` (lines 163 and 630).
  - Public fields `code: Option<u16>` and `headers: &'h mut [Header<'b>]`.
  - `Header { name: &'a str, value: &'a [u8] }`.
  - `Error` has exactly seven variants and is not `#[non_exhaustive]`, so `raw.rs::map_error`
    is exhaustive.
  - Edition 2018, no `rust-version`.
  - Lifetimes in `raw.rs:62-67` (`h.name.as_bytes()`, `h.value`, both `'buf`) satisfy
    `evaluate_headers`' `I: IntoIterator<Item = (&'a [u8], &'a [u8])>`.
- MSRV: `<[u8]>::trim_ascii` (1.80), slice `strip_prefix`/`strip_suffix`, `is_some_and`,
  let-else, `core::error::Error`.
- No indexing reachable from input. All loops are bounded by limits.
- Test expectations: the HSTS "too many" input has 17 directives (index 16 ≥ 16);
  the cookie attribute limit is 33 `x` plus `Secure`; the header limit is 128 vs 133;
  cookie ordinals 0–3 in the multi-cookie test are correct.

Open issues: none blocking.

Compile confidence (estimate): **high**.
