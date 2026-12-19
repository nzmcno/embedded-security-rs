# embedded-sec-artifact-digest

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, streaming evidence hashing for `no_std` targets. `ArtifactHasher` feeds chunks
into SHA-256 (optionally SHA-512, or SHA-1 for matching legacy records only), records the
exact byte length and chunk count with overflow checks, and enforces caller limits.
`Digest256` compares in constant time (`subtle`), renders lowercase hex into a caller
buffer or via `Display`, and parses hex strictly. `Manifest<N>` stores up to `N`
`(artifact id, length, SHA-256)` entries and verifies re-hashed artifacts. Intended for
recording and checking the integrity of evidence (firmware dumps, partition tables,
captures) during authorized assessments.

This is a **wrapper**: every hash function comes from RustCrypto. A digest records what
was hashed; it is not a signature and does not prove origin.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (unverified) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `sha512` | no | `ArtifactHasher::with_sha512`, `ArtifactDigests::sha512` |
| `legacy-sha1` | no | `ArtifactHasher::with_legacy_sha1` (SHA-1 is collision-broken; legacy matching only) |
| `alloc` | no | `DigestValue::to_hex_string` |
| `std` | no | implies `alloc`; `impl std::io::Write for ArtifactHasher` |

## Example

```rust,ignore
use embedded_sec_artifact_digest::{ArtifactHasher, ArtifactId, HasherLimits, Manifest, ManifestEntry};

let mut h = ArtifactHasher::new(HasherLimits::new(16 << 20, 1 << 16));
for chunk in flash_reader_chunks {
    h.update(chunk)?;                 // Err on limit/overflow; chunk not absorbed
}
let d = h.finalize();
let mut hex = [0u8; 64];
println!("{} bytes sha256={}", d.len, d.sha256.encode_hex(&mut hex)?);

let mut manifest = Manifest::<8>::new();
manifest.push(ManifestEntry::from_digests(ArtifactId::new("app0.bin")?, &d))?;
```

See `examples/hash_artifacts.rs`.

## Resource use (estimates, not measurements)

- No heap (except `to_hex_string` with `alloc`). No recursion.
- `ArtifactHasher`: SHA-256 state ~112 bytes + counters/limits 32 bytes; +~216 bytes with
  SHA-512 enabled; +~100 bytes with SHA-1.
- `Manifest<N>`: roughly `N * (112..=120)` bytes plus one `usize` for the length. This is an
  unmeasured estimate, because Rust's layout is unspecified. Each slot is an
  `Option<ManifestEntry>`. A `ManifestEntry` holds an `ArtifactId` (64 + 1 bytes), a `u64`
  length and a 32-byte SHA-256: 105 bytes of fields, padded to 112 where `u64` is 8-byte aligned.
  No field has a niche, so the `Option` adds a tag rounded up to the alignment, which gives about
  120 bytes per slot. The low end assumes 4-byte `u64` alignment: 108 bytes for the entry,
  112 for the slot. Confirm with `size_of::<Manifest<N>>()` during validation.
- Hex output needs a 64-byte buffer for SHA-256.

## Limitations and unsupported cases

- SHA-512/SHA-1 must be enabled before the first `update`.
- No serialization format for manifests (planned P1 `evidence-manifest`).
- No hardware SHA acceleration; software RustCrypto implementations only.
- Constant-time equality covers digest contents; ids and lengths are compared normally.

## Reused crates vs. new code

- Reused: `sha2` 0.10 (SHA-256/512), `sha1` 0.10 (optional), `subtle` 2.x (constant-time
  equality). The 0.10 line is used because 0.11 requires Rust 1.85+.
- New: limits/length/chunk accounting, digest value type with strict hex, bounded
  manifest. No existing general-purpose `no_std` crate combining these was found
  (see `docs/design.md`).

## License

Licensed under either of MIT or Apache-2.0 at your option.
