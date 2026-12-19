# Design

## Problem

Evidence handling needs a deterministic, hashable manifest of collected
artifacts and interoperability with `sha256sum -c`, on hosts and on
microcontroller-based collectors without a heap.

## Non-goals

Hashing artifacts (caller or `artifact-digest` package, no dependency), JSON
parsing, signatures/trusted time, full RFC 8785, non-text `sha256sum` modes.

## Evidence of gap (links, date checked)

2026-12-19, see `../../../specifications/evidence-manifest.md`: uu_sha256sum
0.13.0 (std CLI, rust_version 1.89), serde_json_canonicalizer 0.4.1 and
olpc-cjson 0.1.4 (serde_json/alloc), prooftrail-core 0.2.0 (desktop scope).
Negative search results are not proof of absence.

## Public API

`Manifest<'a, const N>` (`new`, `push`, `entries`, `find`, `verify`,
`write_canonical_json`, `to_canonical_json`, `write_sha256sum`,
`self_digest` [sha2]); `Entry<'a>` (`new`, `with_source`, `with_acquired_at`,
`with_sensitivity`, getters, `verify`); `ArtifactKind`, `Sensitivity`,
`Verification`, `Rfc3339`/`DateTime`, `SliceWriter`, `parse_sha256sum` →
`ChecksumLines` → `ChecksumLine`, `parse_sha256_hex`, `digests_equal`,
policy predicates `is_valid_identifier`/`is_valid_artifact_id`/`is_valid_source`.

## Input/output formats

- Canonical JSON: fixed schema, keys sorted bytewise (= RFC 8785 order for
  ASCII keys), no whitespace, RFC 8785 §3.2.2.2 escaping, `null` for absent
  optionals, integers ≤ 2^53−1. Top-level keys: `case_id`, `created_at`,
  `creator_tool`, `entries`, `format`, `version`. Entry keys: `acquired_at`,
  `id`, `kind`, `sensitivity`, `sha256`, `size`, `source`.
- `sha256sum`: `<64 hex>  <name>\n`; written lowercase; parsed either case.

## Invariants

- One file-name policy shared by entry construction, both writers and the
  parser, so names never need escaping and every written line re-parses.
- Entry ids unique; entry order preserved.
- Output deterministic; `self_digest` = SHA-256(canonical JSON).
- Parser: fused, stops at first error, ≤ `MAX_LINE_LEN + 1` bytes examined per
  line, never panics.

## Resource limits (estimates)

See README. `Manifest::push` is O(N) (duplicate check).

## Error model

`Error` (construction/serialization) and `ParseError { line, kind }` with
`ParseErrorKind`; all `Copy`, `Display`, `core::error::Error`.

## Dependencies and features

`subtle` (always; constant-time compare), `sha2` (feature). Pinned to the
1.81-compatible lines (`sha2` 0.10, not 0.11 which needs Rust 1.85+).

## Threat model

Crafted manifests (path traversal, newline injection, CRLF, overlong lines,
escapes, non-UTF-8) are rejected by the strict parser. JSON escaping covers all
control characters. `Debug` for `Entry` omits the free-text source (may name
people/sites/device identifiers). Digest comparison is constant-time
(defence in depth; digests are not secret).

## Open questions

- A JSON *reader* for the canonical form (strict, bounded) would allow full
  JSON round trips; deferred until a consumer needs it.
- Other digest algorithms (SHA-512, BLAKE3) would need a generic digest length.
