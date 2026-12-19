# Changelog

## Unreleased

- Follow-up (followup-01): wrapped two lines wider than rustfmt's 100 columns (`src/validate.rs` `finding_from_error`, `tests/validation.rs` truncation test). Formatting only; no behaviour change.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `Elements` bounded fused iterator, `Element` views, `ElementId` / `ExtElementId` / `LengthRule` / `Oui`.
- `validate` / `validate_with` structural validation with `ValidationConfig`, `Finding`, `FindingKind`, `Severity`, `Summary`, `Report<N>`.
- Unit, integration, proptest and fuzz targets authored (not executed).
- Static review (reviewer-04): DSSS channel check expressed with `RangeInclusive::contains` (same behaviour); intra-doc link to `validate` disambiguated.
