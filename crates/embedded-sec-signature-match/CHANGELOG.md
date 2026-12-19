# Changelog

## Unreleased

- Changed (followup-03): `Condition`, `OffsetConstraint`, `Verdict` and
  `FeedStatus` are now `#[non_exhaustive]`. Downstream `match` expressions on
  them need a wildcard arm; constructing variants and `==` comparisons are
  unaffected. `tests/matching.rs` gained wildcard arms. Not compiled, tests
  not run.

## 0.1.0 — unreleased

- Initial experimental source: `PatternByte`, `PatternBuf` (const parser),
  `parse_hex_into`, `Pattern` with `OffsetConstraint`, `Rule`/`Condition`,
  streaming `Scanner` with carry buffer, budget, verdicts and results.
- Not compiled, tests not run, hardware compatibility unverified.
- Static review (reviewer-13): integration test uses `(1..=8).contains(&n)`
  (clippy `manual_range_contains`).
