# Changelog

## Unreleased

- Changed (followup-03): `Locator` is now `#[non_exhaustive]`. Downstream
  `match` expressions on it need a wildcard arm; constructing `ByteRange` /
  `Record` variants is unaffected. No in-crate, test, example or fuzz code
  needed changes. Not compiled, tests not run.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `FindingCode`, `Severity`, `Confidence`, `Category`, `Subject` with `Sensitivity`,
  `RedactionPolicy`, `EvidenceRef`, `Finding`, `FindingSet<N>`, streaming JSON export.
