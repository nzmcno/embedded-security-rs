# Report agent-18

Date: 2026-12-19. Capabilities: binary-regions, evidence-manifest,
signature-match (all P1, all CREATE, PORTABLE_NO_STD). Validation: NOT_RUN —
no cargo/rustc/scripts were run; nothing is claimed to compile or pass.

## Research summary

- binary-regions: rangemap 1.10.0 (alloc-backed), range-overlap 0.0.1
  (pairwise only), nodit/nclist (alloc) — no allocation-free region
  validation/report crate found.
- evidence-manifest: uu_sha256sum 0.13.0 (std CLI, MSRV 1.89),
  serde_json_canonicalizer 0.4.1 / olpc-cjson 0.1.4 (serde_json) — no
  bounded manifest model. Reuses subtle 2.6 and sha2 0.10 (optional).
- signature-match: yara-x 1.25.0 (std, wasmtime, MSRV 1.95), patterns 0.3.2
  (nightly portable_simd), procmod-scan 1.0.2 (Vec, no no_std), memchr (no
  wildcards). Not YARA-compatible by design.
- Negative search results are not proof of absence.

## Static self-review (every file re-read as reviewer/compiler)

Fixed during review:
1. binary-regions `validate.rs`: a nonsensical `u64_edges` test assertion was
   rewritten with hand-checked expectations.
2. binary-regions: crate-private placeholder renamed to public `Region::ZERO`
   so callers can initialise output buffers (used by README/tests/examples).
3. evidence-manifest `time.rs`: `#[allow]` on a tail *expression* (unstable
   `stmt_expr_attributes`) moved to the function.
4. evidence-manifest `sumfile.rs` tests: comparisons of `Vec<Result<..>>`
   with array literals whose `Ok`/`Err` type could not be inferred replaced
   by typed helpers; lifetime of parsed names tied to input via an explicit
   `&'a [u8]` local in `Iterator::next`.
5. evidence-manifest `writer.rs` test: `&mut []` temporary replaced by a
   named empty array.
6. signature-match `pattern.rs`: token-length check simplified to
   `j + 1 >= len`; one test expectation corrected (`"??  "` →
   `TruncatedByte{3}`).
7. signature-match `scanner.rs` tests: patterns no longer borrow from
   `CONST.as_slice()` temporaries (relied on promotion); constants are first
   copied into locals.
8. signature-match integration test: license marker offset corrected to 49
   (hand-counted).
9. evidence-manifest: `sha2` requirement changed to `"0.10"` per coordinator
   MSRV rule (sha2 0.11 needs Rust 1.85+).
10. Removed a stray `SliceWriter` line from a doc test.

Checked: MSRV 1.81 features only (let-else, `split_at_checked` 1.80,
`is_some_and` 1.70, `core::error::Error` 1.81, `#[default]`, inline format
args); no let-chains/`is_none_or`. `#![no_std]`, `#![forbid(unsafe_code)]`,
`#![warn(missing_docs)]` in every crate; all pub items documented. No
unwrap/expect/indexing on input-derived values in library code (indexing in
const fns is guarded; `copy_within` ranges follow internal invariants).
subtle API (`ConstantTimeEq for [T]`, `From<Choice> for bool`) and sha2/digest
0.10 API (`Digest::new/update/finalize`, `Sha256`) checked in local registry
sources.

## Unresolved issues / assumptions

- `PatternBuf::as_slice` is not `const` (avoided relying on const
  `split_at`); static rules use `PatternByte` arrays directly.
- `alloc`/`std` features are reserved no-ops (template consistency).
- RAM figures are estimates; no hardware measurements.
- proptest 1.12 needs a newer host toolchain than the 1.81 library MSRV
  (dev-only, accepted by coordinator).
- `libfuzzer-sys` license recorded UNVERIFIED; sha2 transitive deps not
  individually inspected.
- signature-match uses naive O(n·Σm) matching; BMH deferred.
- evidence-manifest canonical JSON is an RFC 8785 *subset*; no JSON reader.
