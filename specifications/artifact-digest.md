# Specification: embedded-sec-artifact-digest

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | WRAP |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-09 |

## Problem

Evidence handling (firmware dumps, partition tables, capture files) needs a small,
bounded, `no_std` streaming hasher that records the exact byte length and chunk count,
enforces caller limits, produces SHA-256 (and optionally SHA-512, or SHA-1 for legacy
interoperability only), compares digests in constant time, renders/parses lowercase hex
without allocation, and records `(artifact id, length, digest)` manifest entries in a
fixed-capacity manifest that can verify a re-hashed artifact.

## Non-goals

- No hash algorithm implementations: all primitives come from RustCrypto (`sha2`,
  `sha1`). No MD5 here.
- No signatures, MACs, timestamps or trusted time.
- No manifest serialization format (JSON/CBOR); that is P1 `evidence-manifest`.
- No file system or I/O beyond an optional `std::io::Write` adapter.

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms:
`evidence hash`, `artifact digest`, `file hash manifest`,
`sha256 no_std streaming manifest`, `checksum evidence forensic`). Negative results are
not proof of absence.

| Crate | Version | URL | Observation | License |
|---|---|---|---|---|
| sha2 | 0.10.9 | https://crates.io/crates/sha2 | `no_std` SHA-2 family, streaming `Digest` API; the established implementation | MIT OR Apache-2.0 (local Cargo.toml) |
| subtle | 2.6.1 | https://crates.io/crates/subtle | Constant-time `ConstantTimeEq` for `[T]` | BSD-3-Clause (local Cargo.toml) |
| minco-release | 1.12.0 | https://crates.io/crates/minco-release | "Immutable release manifests and artifact digest verification for Minco" (description only) | application specific; not inspected |
| turul-ai-catalog-trust | 0.0.29 | https://crates.io/crates/turul-ai-catalog-trust | Signed payloads/artifact digests for an AI catalog (description only) | application specific; not inspected |
| wist-artifact | 0.1.0 | https://crates.io/crates/wist-artifact | Artifact transfer/digest for "wist" (description only, reads URLs) | application specific; not inspected |
| attest-ledger-core | 0.2.0 | https://crates.io/crates/attest-ledger-core | Hashing + Ed25519 anchoring for a ledger (description only) | not inspected |

No general-purpose, `no_std`, bounded evidence-hashing wrapper with length/chunk limits
and a fixed-capacity manifest was found. Decision WRAP: thin, typed wrapper over
`sha2`/`sha1`/`subtle`; nothing cryptographic is re-implemented.

## Public API (sketch)

```rust,ignore
pub struct HasherLimits { pub max_len: u64, pub max_chunks: u64 }
pub struct ArtifactHasher;  // new(limits), update(&[u8]) -> Result, len(), chunk_count(), finalize()
pub struct ArtifactDigests { len, chunks, sha256: Digest256, [sha512], [sha1_legacy] }
pub struct DigestValue<const N: usize>;  // Digest256 = <32>, Digest512 = <64>, LegacySha1Digest = <20>
//   ct PartialEq via subtle, Display lowercase hex, encode_hex(&mut [u8]) -> &str, parse_hex(&str)
pub fn sha256(data: &[u8]) -> Digest256;
pub struct ArtifactId;           // 1..=64 visible ASCII bytes
pub struct ManifestEntry { id, len, sha256 }
pub struct Manifest<const N: usize>; // push / get / iter / verify -> VerifyOutcome
```

## Input/output formats

- Hex: exactly `2 * N` ASCII hex digits; output lowercase; input accepts either case;
  no prefix, whitespace or separators.
- `ArtifactId`: 1..=64 bytes, each `0x21..=0x7E` (visible ASCII, no spaces/controls).

## Invariants

- On `update` error, nothing is absorbed and counters are unchanged.
- `len` equals the sum of absorbed chunk lengths; overflow is an error, never wraps.
- Digest equality is constant time in content (length is a type parameter).

## Resource limits

No heap (except `to_hex_string` under `alloc`). `ArtifactHasher` ~ 112 bytes SHA-256
state + 216 bytes per enabled SHA-512 + ~100 bytes SHA-1 (estimates).
`Manifest<N>` ~ `N * 112` bytes (estimate).

## Error model

`Error`: `LengthOverflow`, `ChunkCountOverflow`, `LengthLimitExceeded{limit}`,
`ChunkLimitExceeded{limit}`, `BufferTooSmall{needed}`, `InvalidHexLength{expected,found}`,
`InvalidHexDigit{position}`, `InvalidDigestLength{expected,found}`, `EmptyArtifactId`,
`ArtifactIdTooLong{len}`, `InvalidArtifactIdByte{position}`, `ManifestFull`,
`DuplicateArtifact`.

## Dependencies / features

| Dependency | Version | Optional | Note |
|---|---|---|---|
| sha2 | 0.10.9 | no | `default-features = false`; pulls digest 0.10.7 |
| subtle | 2.6.1 | no | `default-features = false` |
| sha1 | 0.10.6 | yes (`legacy-sha1`) | `default-features = false`; digest ^0.10.7 (crates.io API) |

| Feature | Default | Effect |
|---|---|---|
| `sha512` | no | also compute SHA-512 (sha2) |
| `legacy-sha1` | no | also compute SHA-1, for matching legacy records only; SHA-1 is collision-broken |
| `alloc` | no | `DigestValue::to_hex_string` |
| `std` | no | implies `alloc`; `impl std::io::Write for ArtifactHasher` |

0.10 line chosen: sha2 0.11.x needs Rust 1.88 / edition 2024 and sha1 0.11 needs 1.85
(local Cargo.toml), above MSRV 1.81. sha2 0.10.9, sha1 0.10.6 and md-5 0.10.6 all
depend on `digest ^0.10.7`, so one `digest` version is resolved.

## Licensing rationale

Wrapper code is MIT OR Apache-2.0. Dependencies: sha2/sha1 MIT OR Apache-2.0, subtle
BSD-3-Clause (permissive, notice preserved in THIRD_PARTY_NOTICES.md).

## Threat model

Inputs may be huge or adversarial: limits bound length and chunk count; counters use
checked arithmetic. Hex parsing is strict (no silent truncation). Constant-time equality
avoids leaking how many leading bytes of an expected digest matched (relevant when a
digest acts as a capability). SHA-1 is gated and labelled legacy.

## Synthetic examples / known answers

FIPS 180-2 / NIST CSRC example values (https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values,
https://csrc.nist.gov/pubs/fips/180-4/upd1/final):
- SHA-256("abc") = `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
- SHA-256("") = `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- SHA-256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") =
  `248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1`
- SHA-512("abc") = `ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f`
- SHA-1("abc") = `a9993e364706816aba3e25717850c26c9cd0d89d`

## Acceptance cases

1. KATs above, one-shot and chunked ("a","b","c").
2. Limit exactly reached succeeds; +1 byte / +1 chunk fails without absorbing.
3. Hex round trip; uppercase accepted; wrong length, non-hex, `0x` prefix rejected;
   encode into 63-byte buffer fails.
4. `ArtifactId` boundaries 0, 1, 64, 65 bytes, space/control/non-ASCII rejected.
5. Manifest: capacity exhaustion, duplicate id, verify Match/LengthMismatch/DigestMismatch/UnknownArtifact.
6. Property tests: arbitrary chunking equals one-shot; hex round trip; parse_hex never panics.

## Validation status

NOT_RUN.
