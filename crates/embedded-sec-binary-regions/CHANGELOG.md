# Changelog

## Unreleased

- Changed (followup-03): the `Label` field type now uses a private
  module-level `LABEL_MAX_LEN` constant instead of the struct's own associated
  constant; `Label::MAX_LEN` remains public with the same value (16) and is an
  alias of it. No public API or behaviour change. Not compiled, tests not run.

## 0.1.0 — unreleased

- Initial experimental source: `Region`, `Label`, `RegionKind`, `slice_range`,
  `validate_regions` with `ValidationPolicy`/`Finding`, `RegionMap<N>`,
  `FillRunScanner`, `RegionSink`, `scan_fill_runs`.
- Not compiled, tests not run, hardware compatibility unverified.
