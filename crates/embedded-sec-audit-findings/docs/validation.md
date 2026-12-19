# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --doc
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example report
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
```

## Hardware validation plan

Pure data library; no peripherals. On ESP32-S3: measure `size_of::<Finding>()` and
`FindingSet<16>` stack/static footprint, and JSON export throughput into a UART-backed
`fmt::Write`. Confirm `const fn FindingCode::new` evaluates at compile time on the
Xtensa toolchain.

## Authored tests

- Unit tests in every module (`src/*.rs`): code charset/length boundaries (0, 1, 23, 24, 25),
  const construction, ordering; text capacity boundaries incl. multi-byte; redaction for each
  mode, Secret downgrade, missing pseudonym; evidence range overflow; evidence capacity;
  dedup/merge maxima and dropped evidence; set capacity 0/1/2; counts, max severity,
  deterministic sort; JSON escaping vectors (quote, backslash, `\b \f \n \r \t`, `\u0000`,
  `\u0001`, `\u000b`, `\u001f`, U+007F passthrough, non-ASCII passthrough); `SliceWriter`
  bounds; finding/set JSON parsed back with `serde_json`.
- `tests/public_api.rs`: end-to-end report under three policies (secret never leaks), dedup,
  rejection counters, redaction matrix, proptest: arbitrary strings round-trip through
  `write_json_string` + `serde_json`, finding JSON always parses, code validation never panics.

## Static review (independent)

- Reviewer: reviewer-12. Date: 2026-12-19. Method: reading only; nothing in this package was compiled, formatted, tested or executed (Validation remains NOT_RUN). Confidence statements are estimates, not compilation results.
- Checked: every file in `src/`, `tests/`, `examples/`, `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`.
  - `const fn FindingCode::new`: a `while` loop with `bytes[i] = b` into a local array and `src[i]` slice indexing. Both are built-in (not `Index`/`IndexMut` trait) place expressions, which `const fn` has allowed since const loops and `if` were stabilized (1.46). Valid at 1.81. `const` items matching on `Result<FindingCode, Error>` with `panic!("literal")` in the `Err` arm need no drop glue, so they are valid.
  - Other `const fn`s: `EvidenceRef::new` (`u64::checked_add`, `Option::is_none`), `with_digest` (field assignment on a by-value `Copy` self), `digest`/`subject` (`Option::as_ref`), `Finding::new` (`[EvidenceRef::PLACEHOLDER; 4]`, `EvidenceRef: Copy`) and `FindingSet::new` (`[const { None }; N]`, inline const 1.79).
  - JSON escaping matches RFC 8259 §7: `"`, `\`, the short escapes `\b \f \n \r \t`, and `\u00XX` (lowercase) for every other byte < 0x20. U+007F and non-ASCII pass through. Escapes are emitted only at ASCII byte positions, so slicing stays on char boundaries. `JsonEscaper` re-borrows `self.inner` implicitly when passed to `escape_body(&mut W, ..)`. In `write_subject` the escaper's borrow of `w` ends before the closing quote.
  - Every expected value was derived again by hand: masked `02:00:00:**:**:**` (keep = min(8, 17/2)), `02:0*:**:**:**:**` (keep 4), `lab****`, `ab**`, `*`, `***`. Also: the evidence JSON with digest `ab` + 30×`00` + `01`, the sort order N, M, A, A/..01, A/..02, Z, and the 16-byte `SliceWriter` failure point (byte 24).
  - serde_json dev-dependency usage (`Value` indexing and `PartialEq<&str>`/`PartialEq<i32>`, `from_str::<String>`) and proptest 1.12 macros (trailing comma, regex strategy `"[ -~]{1,64}"` needs the `std` → `regex-syntax` feature, which is enabled) are fine. Integration tests use only re-exported public items. The `lib.rs` doc-test output (~450 bytes) fits in its 1024-byte buffer.
- Fixes made: none to code (no definite compile, panic or test-intent errors found). `THIRD_PARTY_NOTICES.md`: the serde_json row was updated. Local copies 1.0.154/1.0.157 exist and the license was checked.
- Open issues (not changed):
  - `Locator` is not `#[non_exhaustive]` (API evolution choice, not an error).
  - `Redacted`'s `Debug` prints the *redacted* rendering, which is intended. `EvidenceRef` `Debug` prints the caller digest, which is not sensitive by design.

## Follow-up (followup-03)

Validation: NOT_RUN. Static edit only; nothing was compiled or executed.

- Resolved the reviewer-12 open item: `Locator` (`src/evidence.rs`) is now
  `#[non_exhaustive]`. The only exhaustive match is in-crate
  (`src/json.rs`), which the attribute does not affect. Integration tests,
  the example and fuzz targets use the `EvidenceRef` constructors and never
  match on or construct `Locator` variants (checked by search), so no test
  needed changing.
- Run later: the commands listed above.
