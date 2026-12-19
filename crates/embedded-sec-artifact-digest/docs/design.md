# Design

## Problem

Bounded, streaming evidence hashing with exact length accounting, constant-time digest
comparison, allocation-free hex, and a fixed-capacity manifest. Full specification:
`../../specifications/artifact-digest.md`.

## Non-goals

Hash implementations, signatures/MACs, trusted time, manifest serialization (P1
`evidence-manifest`), file I/O.

## Evidence of gap (links, date checked)

Checked 2026-12-19 via crates.io search (`evidence hash`, `artifact digest`,
`file hash manifest`, `sha256 no_std streaming manifest`, `checksum evidence forensic`).
Results were application-specific (`minco-release`, `turul-ai-catalog-trust`,
`wist-artifact`, `attest-ledger-core`; descriptions only, not inspected). `sha2`/`sha1`
(RustCrypto) and `subtle` are the established primitives and are reused. Decision: WRAP.
Negative search results are not proof of absence.

## Public API

- `ArtifactHasher::{new, default, with_sha512, with_legacy_sha1, update, len, is_empty,
  chunk_count, limits, finalize}`; `HasherLimits::{UNLIMITED, new}`; `ArtifactDigests`.
- `sha256(&[u8]) -> Digest256`.
- `DigestValue<N>` (`Digest256`, `Digest512`, `LegacySha1Digest`): `from_bytes`,
  `from_slice`, `as_bytes`, `into_bytes`, `encode_hex`, `parse_hex`, `to_hex_string`
  (`alloc`), constant-time `PartialEq`/`ConstantTimeEq`, `Display` (lowercase hex).
- `ArtifactId`, `ManifestEntry`, `Manifest<N>` (`push`, `get`, `iter`, `verify`,
  `verify_digests`), `VerifyOutcome`.
- Re-exports `subtle::{Choice, ConstantTimeEq}` because `DigestValue` implements it.

## Input/output formats

Hex: exactly `2N` ASCII hex digits, output lowercase, input either case. `ArtifactId`:
1..=64 bytes in `0x21..=0x7E`.

## Invariants

- `update` is atomic: on error nothing is absorbed.
- `len`/`chunks` never wrap (checked arithmetic).
- All digests in one `ArtifactDigests` cover exactly the same bytes when enabled before
  the first `update`.

## Resource limits (estimates)

See README.

## Error model

Single `Error` enum (`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`).
`VerifyOutcome` is a result, not an error.

## Dependencies and features

`sha2 0.10.9`, `subtle 2.5`, optional `sha1 0.10.6`; all `default-features = false`;
single `digest 0.10` in the graph. 0.11 crates need Rust 1.85+ (MSRV is 1.81).

## Threat model

Large or adversarial input is bounded by limits; counters cannot wrap; hex parsing never
truncates; digest equality is constant time. SHA-1 is opt-in and labelled legacy. A
digest is not authentication: an attacker who can replace the artifact can replace an
unsigned manifest too.

## Open questions

- Whether evidence-manifest (P1) should own `ArtifactId`/`Manifest` and this crate keep
  only hashing; the types are small enough to move.
- Optional adapter for the ESP32-S3 SHA peripheral (would be an ESP32_ADAPTER package).
