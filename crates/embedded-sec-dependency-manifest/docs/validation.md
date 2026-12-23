# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_lockfile
cd fuzz && cargo +nightly fuzz run cargo_lock
cd fuzz && cargo +nightly fuzz run spdx_expression
```

Cross-check: run the reader over this repository's real `Cargo.lock` files (host test)
and compare package counts with `cargo metadata`; compare SPDX parse results with the
`spdx` crate on its test corpus (host-only differential test).

## Authored tests

- `src/lock.rs`: synthetic v4 lockfile, CRLF/comments/ignored sections, 15
  unsupported-syntax cases with line numbers, stanza errors, fused iterator, every
  limit, table capacity, source classification.
- `src/spdx.rs`: precedence (D.4.5), simple forms, `+`, WITH, DocumentRef, 19 error
  cases, slash mode, depth/token/capacity limits incl. hard cap, evaluation lattice,
  unknown-id detection.
- `src/audit.rs`, `src/finding.rs`: every finding kind, ordering, relaxed policy,
  buffer overflow counting.
- `tests/integration.rs`: end-to-end lock and license audits, URL-free findings.
- `tests/proptest_never_panics.rs`: arbitrary bytes, token soup, AND/OR vs reference.
- Fuzz: `cargo_lock`, `spdx_expression` (postfix well-formedness assertion).

## Static review (independent)

- Reviewer: reviewer-22, 2026-12-19. Static reading only; nothing compiled or run.
  Validation stays **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, README,
  docs. Reader state machine borrows (closures over `self` vs `self.current.as_mut()`),
  `Counting` impl with an unconstrained lifetime used only in a bound (legal), turbofish
  `LicenseExpression::<'a, MAX_AUDIT_NODES>`, RPIT `leaves()` capture, `[Node::And; N]`
  initialisers, byte-string literal patterns on `&[u8]` (also inside tuples), postfix
  evaluator bounds (no underflow), `Node`/`LicenseVerdict` non-exhaustive matches in the
  fuzz targets, MSRV-1.81 APIs.
- Hand-traced: lockfile line numbers (stanza lines 5/13/20, TableFull at 20, integration
  error at line 6), 15 unsupported-syntax cases, all limit cases, `lock_findings` order
  (7 findings), license audit (5 findings), integration totals (4 lock / 2 + 1 license).
- SPDX 2.3 Annex D (v2.3.1 page) checked: precedence `+ WITH AND OR` (D.4.5), idstring and
  license-ref ABNF (D.1), `+` only on license-id. Operator case: 2.3 D.2 says operators
  are matched case-sensitively; SPDX 3.0.1 Annex B also permits all-lowercase operators.
  The crate recognises only the uppercase forms. This is now documented in `spdx.rs`
  module docs, the `SpdxError::UnexpectedToken` doc (which had misstated D.2) and the
  README. Mixed case is always rejected.
- Hardening (not a definite error): `Some(b"...")` arguments to functions taking
  `Option<&[u8]>` (tests, example) rewritten as `Some(&b"..."[..])`. Expected-type
  propagation should already coerce these; the change removes the dependency on it.
  No const/static initialiser was touched.
- Doc fix: README/`LockPolicy` claimed format-v1 lockfiles work with
  `require_registry_checksum` disabled. Their quoted-key `[metadata]` table is rejected
  by the reader, so the docs now say so.
- Open: a lone lowercase `and`/`or` or `AND+` parses as a license id; root `version` is
  not restricted to 3/4; `DocumentRef-x:LicenseRef-y` is evaluated by its `LicenseRef`
  part only (documented).
- Compile confidence (estimate, not a compilation result): high.

## Follow-up (followup-03)

Validation: **NOT_RUN**. Changes authored 2026-12-19 by static editing only; nothing was
compiled or executed.

- SPDX operator-looking identifiers (reviewer-22 open item): `src/spdx.rs` lexer now
  returns `SpdxError::OperatorAsIdentifier` for any spelling of `AND`/`OR`/`WITH` that is
  not an operator in the current mode, and for those words with a `+` suffix. Grammar
  checked against SPDX 2.3.1 Annex D (D.1 `idstring = 1*(ALPHA / DIGIT / "-" / ".")`,
  `license-id` = short identifier from Annex A.1, `simple-expression = license-id /
  license-id"+" / license-ref`; D.2 operators case-sensitive) and SPDX 3.0.1 Annex B
  (operators "all upper case or all lower case").
- Optional SPDX 3.0 lowercase-operator mode: `SpdxLimits::allow_lowercase_operators`
  (default `false`), builder `with_lowercase_operators`.
- Root lockfile `version` restricted to 3 or 4 (`LockErrorKind::UnsupportedFormatVersion`,
  duplicate root `version` → `DuplicateKey`).
- New tests (not run): `spdx::tests::operator_words_are_never_license_ids`,
  `spdx::tests::lowercase_operator_mode_spdx_3`, updated `errors` case;
  `lock::tests::root_format_version_restricted_to_3_or_4`; `error::tests::displays`
  extended; `tests/integration.rs` `unsupported_lockfile_format_version_is_rejected`,
  `operator_words_and_lowercase_mode`; proptest token soup now includes lowercase,
  mixed-case and `AND+` tokens in both modes, plus
  `mixed_case_operator_words_never_parse_as_ids`. Fuzz target `spdx_expression` covers
  all four slash/lowercase mode combinations.
- Residual: a future Cargo lockfile format v5 will be rejected until added explicitly.

## Parser differential review (reviewer-39, 2026-12-23)

Method: reading only; nothing was compiled or executed. `src/lock.rs` was compared with
Cargo 1.92.0 (`src/cargo/core/resolver/encode.rs`, `cargo-util-schemas/src/lockfile.rs`),
the `toml_parser` lexer and TOML 1.0.0.

- Fixed: a `[root]` table was an ignored section. Cargo inserts it as the first package
  in every lockfile version (`encode.rs` 166-172), so a package with, for example, a git
  source was missing from the audit without an error. Test: `root_table_is_a_package`.
- Checked, no hidden package or changed value found: bare CR, comments, quoted and dotted
  keys, inline tables, literal and multi-line strings, escapes, nested arrays, integer
  forms, lockfile version 5, case of source kinds. Where the crate differs, it reports an
  error or accepts a file that Cargo rejects.
- Documented: packages without `source` that Cargo resolves again, `[[patch.unused]]`,
  byte order mark (README, Limitations).
- Compile confidence (estimate, not a compilation result): high.

## Review of later changes (independent)

Reviewer: reviewer-46. Date: 2026-12-23. Commit: d06b87c6. Method: reading only; nothing
was compiled or run. Validation stays **NOT_RUN**.

- Confirmed in the source of Cargo 1.92.0 (tag 0.93.0): `encode.rs` 166-172 inserts
  `[root]` as the first package without looking at the lockfile version, and a package
  without `source` and without a matching path dependency is skipped.
- Checked: `parse_header`, the new test, and `audit_lock` with a `[root]` package. It is
  treated like any other package; no new false alarm found. `[[root]]` and `[package]`
  stay ignored sections; Cargo rejects such files.
- Fixed (documentation): three comments in `src/lock.rs` and `src/error.rs` spoke of
  `[[package]]` stanzas only.
- Not checked: how Cargo resolves a skipped package again.
- Compile confidence (estimate, not a compilation result): high.
