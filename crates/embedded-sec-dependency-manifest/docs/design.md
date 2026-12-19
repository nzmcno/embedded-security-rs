# Design

Authoritative spec: `../../../specifications/dependency-manifest.md`.

## Problem

Check supplied dependency metadata (Cargo.lock, declared SPDX expressions) against a
supply-chain policy in no_std, without allocation and with bounded resources.

## Non-goals

Dependency resolution, network access, advisory databases, full TOML, SBOM generation,
CycloneDX/SPDX document parsing (future work: a bounded JSON scanner over CycloneDX
`components[].{name,version,purl,licenses}`).

## Evidence of gap (checked 2026-12-19, crates.io API)

`cargo-lock` 11.1.0 (Apache-2.0 OR MIT, std `BTreeMap`, MSRV 1.85), `spdx` 0.13.8
(Apache-2.0 OR MIT, alloc, MSRV 1.85), `spdx-expression` 0.5.2 (MIT, std),
`spdx-rs` 0.5.5 (MIT, std), `cyclonedx-bom` 0.9.0 (Apache-2.0, std, MSRV 1.86),
`toml` 1.2.3 / `toml_parser` 1.1.7 (MSRV 1.85). None offers a no_std, allocation-free,
MSRV-1.81 reader plus policy findings. Absence in search is not proof of absence.

## Architecture

- `lock.rs`: `LockReader` iterator (state machine: section, open stanza builder, open
  array) → `LockPackage` borrowing the input; `PackageTable<N>` fixed storage. The root
  `version` must be `3` or `4` (once); other values fail closed with
  `LockErrorKind::UnsupportedFormatVersion` because the subset was written against
  v3/v4 and a future format may change semantics the reader cannot detect. A finding was
  considered instead, but an unknown format makes every later package record
  untrustworthy, so the reader stops, as Cargo does.
- `spdx.rs`: lexer (identifier runs incl. `:` for DocumentRef, `+` suffix, operators
  only when exactly uppercase, or exactly lowercase with
  `SpdxLimits::allow_lowercase_operators` per SPDX 3.0.1 Annex B; any other spelling of
  `AND`/`OR`/`WITH`, or one with `+`, is `SpdxError::OperatorAsIdentifier` and never a
  license id), recursive descent (`or → and → atom`) emitting postfix
  nodes; `evaluate` folds postfix with a verdict stack (AND = min, OR = max).
- `audit.rs`: policy structs with const builders; `audit_lock`, `audit_licenses`.
- `finding.rs`: `DependencyFinding`, `FindingSink`, `FindingBuffer<N>`.

## Invariants

- Reader yields at most one `Err`, then fuses. Every loop is bounded by input length,
  line limit or list length.
- Parser recursion ≤ `min(max_depth, 32)` parenthesis levels (3 frames per level).
- Parser output is always a well-formed postfix sequence; `evaluate` fails closed
  (`Denied`) if it ever were not.
- Findings borrow names/versions/ids from the inputs; never source URLs/checksums.

## Error model

`LockError { line, kind }`, `SpdxError`; Copy, `#[non_exhaustive]`, Display,
`core::error::Error`. `audit_licenses` turns any `SpdxError` into a
`LicenseUnparseable` finding.

## Threat model

Inputs may be attacker-controlled (malicious PR lockfiles, crafted license strings):
line/array/package/token/depth/capacity limits prevent resource exhaustion; unknown
syntax is rejected, not guessed. Git URLs can reveal private infrastructure, so they are
kept out of findings. The audit does not prove absence of malicious code: it only flags
metadata.

## Open questions

- Should duplicate same-name same-version entries from different sources get a separate kind?
- Should `known_ids` be backed by an optional generated SPDX list feature?
- CycloneDX JSON scanning scope and limits.
- When Cargo ships a lockfile format v5, add it to the accepted set only after checking
  that the subset still holds.
