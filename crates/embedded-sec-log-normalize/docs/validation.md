# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example normalize_lines
cd fuzz && cargo +nightly fuzz run normalize_and_export
```

## Hardware validation plan

Build for `xtensa-esp32s3-none-elf`, feed captured-on-device (synthetic) ESP-IDF lines
from UART into `parse_esp_idf`/`normalize`, measure stack usage of `normalize` +
`write_json_line` with a fixed-size `fmt::Write` buffer, and confirm no heap use.

## Authored tests

- Unit tests in every module (`src/*.rs`): RFC 5424 §6.5 examples 1–4, PRI/VERSION/
  header/SD error cases, SD/line limits, escapes, RFC 3339 known values (hand-derived
  Unix seconds), leap-day rules, RFC 3164 heuristics, ESP-IDF colour/tag/timestamp forms,
  logfmt grammar, export escaping/UTF-8 replacement/redaction/truncation/writer errors.
- `tests/integration.rs`: public-API end-to-end cases, redaction, log forging, limits,
  Debug redaction.
- `tests/proptest_never_panics.rs`: never-panic over arbitrary bytes, export single-line
  and control-free invariant, logfmt generation round trip, RFC 3339 vs `days_from_civil`.
- `fuzz/fuzz_targets/normalize_and_export.rs`: all parsers + export with a checking sink.

## Static review (independent)

- Reviewer: reviewer-22, 2026-12-19. Static reading only; nothing compiled or run.
  Validation stays **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, README,
  docs. Imports/paths, borrow and lifetime patterns (`Fields` iterator `&mut` state,
  `Text::copy_to`, `strip_sgr`), const fns, byte-string coercions in tables/tuples/struct
  fields, MSRV-1.81 APIs (`div_ceil`, `is_some_and`, let-else), `write!` on `?Sized`
  writers, non-exhaustive types used from integration tests, proptest macro syntax
  (trailing comma accepted by proptest 1.12 `sugar.rs`; regex strategies need the `std`
  feature, which is enabled).
- Known answers recomputed by hand: RFC 5424 §6.5 ex. 1 → 1 065 910 455 s, ex. 2
  (−07:00) → 1 061 727 255 s; `days_from_civil` 2000-01-01 = 10 957, 2000-03-01 = 11 017;
  PRI 34 = auth/crit, 165 = local4/notice; JSON escapes (`\u001b`, `\u0085`, `\u2028`,
  `\ufffd` for C0 AF / ED A0 80 / E0 80 80 / truncated sequences); export golden string;
  every RFC 5424/3164/ESP-IDF/logfmt error-case expectation.
- Fix: `parse_rfc5424` accepted 7–9 TIME-SECFRAC digits (the shared RFC 3339 parser
  allows 9 for logfmt); RFC 5424 §6.2.3 allows at most 6. Added `secfrac_digits` check
  (→ `InvalidTimestamp`) plus a reject (7 digits) and an accept (6 digits) test; doc note
  in `parse_rfc3339`.
- Open: VERSION `2..=999` is accepted and reported (RFC 5424 defines only `1`; a later
  version's header layout is unknown). PARAM-VALUE with an unescaped `]` is accepted
  (lenient). RFC 5424 MSG is not UTF-8 validated (export replaces invalid sequences).
- Compile confidence (estimate, not a compilation result): high.

## Follow-up (followup-03)

- Date: 2026-12-19. Static authoring only; nothing compiled or run. **Validation: NOT_RUN.**
- Resolves reviewer-22's open items:
  - VERSION `2..=999` → `ParseError::UnsupportedVersion` by default;
    `Limits::allow_unknown_rfc5424_version` opts in (value kept in `Rfc5424Record::version`).
  - Unescaped `]` in PARAM-VALUE → still accepted by default, now flagged by
    `StructuredData::has_unescaped_bracket()`; `Limits::strict_sd_param_escapes` rejects it
    with `InvalidStructuredData`.
- Still open: RFC 5424 MSG is not UTF-8 validated when the BOM is present.
- Tests authored: `rfc5424::tests::{unsupported_version_rejected_by_default,
  unescaped_bracket_in_param_value}`, `limits::tests::builders_set_only_their_flag`,
  `error::tests` display check, `tests/integration.rs::{rfc5424_unsupported_version_is_rejected_unless_allowed,
  rfc5424_unescaped_bracket_lenient_by_default_strict_on_request}`, a strict-mode invariant
  in `tests/proptest_never_panics.rs` and in the fuzz target.
- Commands to run later: `cargo test --manifest-path crates/embedded-sec-log-normalize/Cargo.toml --all-features`,
  `cargo clippy --manifest-path crates/embedded-sec-log-normalize/Cargo.toml --all-targets -- -D warnings`,
  `cargo +nightly fuzz run normalize_and_export` (from the crate directory).
