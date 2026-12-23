# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Static review: events at the same version follow record order, including `last_affected`;
  entries without version data, and malformed package versions compared only with listed
  versions, are `Indeterminate`; listed versions are compared by SemVer precedence in SemVer
  ecosystems; long inventory strings are charged to the work budget. `Indeterminate` now has
  optional `range_index` and `range_type`.
- Ecosystem strings that differ only by a `:` suffix on one side (`Debian`, `Debian:12`) give
  `Indeterminate(EcosystemSuffix)` instead of `NotApplicable`.
