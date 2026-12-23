# Changelog

## Unreleased

- SPDX: a word equal to `AND`/`OR`/`WITH` ignoring ASCII case that is not an operator
  in the current mode (lowercase in strict mode, mixed case, or with a `+` suffix such
  as `AND+`) is now rejected with the new `SpdxError::OperatorAsIdentifier` instead of
  being parsed as a license id. `MIT and Apache-2.0` now reports
  `OperatorAsIdentifier` (was `UnexpectedToken`).
- SPDX: new `SpdxLimits::allow_lowercase_operators` field (default `false`) and
  `SpdxLimits::with_lowercase_operators` builder accept the all-lowercase operators
  `and`/`or`/`with` (SPDX 3.0.1 Annex B). Mixed case stays rejected.
- Cargo.lock: the root `version` must be the integer `3` or `4`; other values fail with
  the new `LockErrorKind::UnsupportedFormatVersion`, a repeated root `version` with
  `LockErrorKind::DuplicateKey`. Files without a root `version` are unaffected.
- Cargo.lock: the `[root]` table is read as a package, as Cargo does. It was an ignored
  section, so its package was missing from the audit (reviewer-39).
- Not compiled, tests not run (followup-03).

## 0.1.0 — unreleased

- Initial experimental source: bounded Cargo.lock subset reader and package table,
  SPDX 2.3 Annex D expression parser with depth/token/capacity limits and allow/deny
  evaluation, lock and license audits with bounded finding buffer. Not compiled, tests
  not run, hardware compatibility unverified.
