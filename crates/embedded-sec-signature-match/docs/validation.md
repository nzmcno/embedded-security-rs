# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example scan_markers
cd fuzz && cargo +nightly fuzz run hex_pattern -- -max_total_time=300
cd fuzz && cargo +nightly fuzz run chunked_scan -- -max_total_time=300
```

## Hardware validation plan

Pure logic. On an ESP32-S3: scan a synthetic partition via 4 KiB flash reads
with `Scanner<16, 31>`, compare results with a host one-shot scan of the same
bytes, and measure throughput and stack use for 1/8/16 patterns.

## Authored tests

- Unit: `pattern.rs` (nibble/full wildcards, strict syntax rejections with
  indices, capacity boundaries, const parse, `end_bounds` at u64 edges),
  `rule.rs` (conditions), `scanner.rs` (match across every split point and
  1-byte chunks, wildcard tails, `at`/`within` boundaries, `at` near
  `u64::MAX`, results/verdicts lifecycle, budget exhaustion mid-chunk /
  exact / zero, all validation errors, overlapping occurrences, redacting
  Debug), `error.rs` (Display).
- Integration (`tests/matching.rs`): static rules over every chunk size,
  budget → Inconclusive, runtime-parsed patterns; proptest: chunked ==
  one-shot == naive reference with random wildcards and constraints, budget ==
  truncated input, parser never panics and accepted text has shape `3n-1`,
  Display/parse round trip.
- Fuzz: `hex_pattern` (const and runtime parsers agree), `chunked_scan`
  (chunked == one-shot).

## Static review (independent)

- Reviewer: reviewer-13. Date: 2026-12-19. Method: reading only. Nothing was compiled or executed, so Validation stays NOT_RUN.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/` and `THIRD_PARTY_NOTICES.md`. Specifically:
  - Cross-chunk carry. By induction `carry_len == min(CARRY, position)`: `update_carry` keeps `min(carry_len, CARRY - len) + len`, and its `- CARRY` / `CARRY -` subtractions are guarded by the branch condition; `CARRY = 0` is handled. Each candidate is tested only in the chunk where its end offset `e ∈ (pos_before, pos_after]` arrives. Those intervals partition the stream, so each absolute start is tested exactly once. `start = e - m >= pos_before + 1 - m >= pos_before - CARRY` (`m <= CARRY + 1` is validated) and `>= window_start`, so `rel` is always inside `carry ++ data`. Ends are increasing across and within chunks, so the first recorded offset is the lowest. Retired patterns are skipped (`Some(None)` check).
  - Budget accounting: `remaining = budget - position`. A chunk is truncated to `remaining` (`usize::try_from` succeeds because `remaining < chunk.len()`). `position <= budget`. Using exactly the budget does not count as exhaustion. A zero budget is handled.
  - `const fn` validity at 1.81: `PatternBuf::parse`, `next_token` and `nibble` use only built-in slice indexing, local array element assignment, `match` instead of `?`, and `Copy` types with no drop glue. `panic!` with a literal in const context (1.57) is used in tests and the example. `end_bounds` uses a match guard (allowed).
  - Arithmetic in `find_first`: `pos_before + 1`, `end - m` (`end >= min_end >= m`) and `end += 1` (`end < hi`) cannot overflow. `At(x)` with `x + m > u64::MAX` yields `None`.
  - All unit, integration and doc-test expectations were worked out again by hand: every split point, 1-byte chunks, nibble wildcards, `at`/`within` boundaries, result vectors, budget cases, validation-error order, the "LICENSE" offset 49 and the config magic at 10.
- Fixes made: `tests/matching.rs` `parser_never_panics`: `n >= 1 && n <= 8` → `(1..=8).contains(&n)`. The old form trips clippy `manual_range_contains` under the documented `--all-targets -D warnings`. Lint only, not a compile error.
- Open issues: `Condition`, `OffsetConstraint`, `Verdict` and `FeedStatus` are not `#[non_exhaustive]` (api.md suggests it for enums that may grow). Changing that now would break the exhaustive `match` in `tests/matching.rs::naive_first`, so it is left to the author.

## Follow-up (followup-03)

Validation: NOT_RUN. Static edit only; nothing was compiled or executed.

- Resolved the open issue above (reviewer-13): `#[non_exhaustive]` added to
  `Condition` (`src/rule.rs`), `OffsetConstraint` (`src/pattern.rs`),
  `FeedStatus` and `Verdict` (`src/scanner.rs`). In-crate matches stay
  exhaustive (the attribute only affects other crates). The two exhaustive
  `match c { .. }` expressions on `OffsetConstraint` in `tests/matching.rs`
  (`naive_first` and `chunked_equals_reference`) now end with a
  `_ => unreachable!(..)` arm; the `constraint()` strategy only produces the
  three existing variants. The example, fuzz targets and doc tests only
  construct or compare these enums, so they needed no change.
- `#[derive(Default)]` with `#[default] Anywhere` on a `#[non_exhaustive]`
  enum is permitted (only a `#[non_exhaustive]` *variant* cannot be
  `#[default]`).
- Run later: `cargo test --test matching` and the commands listed above.
