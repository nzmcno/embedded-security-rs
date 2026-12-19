# embedded-sec-evidence-manifest

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Chain-of-custody manifests for **authorized** assessments: a bounded,
allocation-free model of collected artifacts (id/file name, kind, size,
caller-computed SHA-256, optional source, acquisition time, sensitivity
marking) with deterministic canonical JSON output (RFC 8785 subset) through
`core::fmt::Write`, a `sha256sum`-compatible line writer and strict parser,
constant-time digest verification (`subtle`), and an optional manifest
self-digest (`sha2`). Times are caller-supplied Unix seconds formatted as
RFC 3339 UTC. The crate never hashes artifacts and never reads a clock.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `sha2` | no | `Manifest::self_digest()` — SHA-256 of the canonical JSON (RustCrypto `sha2` 0.10) |
| `alloc` | no | Reserved; no additional API in 0.1.0 |
| `std` | no | Reserved; implies `alloc` |

## Example

```rust,ignore
use embedded_sec_evidence_manifest::*;

let mut m = Manifest::<8>::new("CASE-2026-001", "embedded-sec-demo/0.1", now_unix)?;
m.push(Entry::new("fw/app.bin", ArtifactKind::FirmwareImage, size, digest)?
    .with_acquired_at(acquired_unix)?
    .with_source("synthetic bench image")?)?;

let n = m.to_canonical_json(&mut buf)?;          // or write_canonical_json(&mut impl fmt::Write)
m.write_sha256sum(&mut sink)?;                    // "<hex>  fw/app.bin\n"
for line in parse_sha256sum(input) { let line = line?; /* line.verify(&computed) */ }
let v = m.verify("fw/app.bin", size, &computed)?; // constant-time digest compare
#[cfg(feature = "sha2")] let self_hash = m.self_digest()?;
```

Canonical JSON shape (one line in reality):

```text
{"case_id":"CASE-2026-001","created_at":"2027-01-01T00:00:00Z","creator_tool":"embedded-sec-demo/0.1",
 "entries":[{"acquired_at":null,"id":"fw/app.bin","kind":"firmware_image","sensitivity":"confidential",
 "sha256":"<64 lowercase hex>","size":16,"source":null}],"format":"embedded-sec-evidence-manifest","version":1}
```

## Resource use (estimates, not measurements)

| Item | Estimate |
|---|---|
| `Entry` | ~96 bytes (64-bit host), less on 32-bit |
| `Manifest<N>` | `96 * N + 64` bytes |
| JSON per entry | ~230 bytes + id + source |
| Parser state | 3 words; ≤ 195 bytes scanned per line |

No heap, no recursion, no `unsafe`.

## Limitations and unsupported cases

- Not a JSON parser; JSON is write-only. Canonical form is an RFC 8785
  subset (ASCII-restricted strings, integers ≤ 2^53−1).
- `sha256sum` binary mode (` *name`), BSD tags, escaped names, CRLF and
  names outside `[A-Za-z0-9._-]` components are rejected.
- Timestamps: 1970-01-01 to 9999-12-31 UTC, no leap seconds, no sub-seconds.
- Digests are SHA-256 only and are supplied by the caller.

## Reused crates vs. new code

| Crate | Use |
|---|---|
| `subtle` 2.6 (BSD-3-Clause) | `ConstantTimeEq` for digest comparison |
| `sha2` 0.10 (MIT OR Apache-2.0, optional) | manifest self-digest |

Everything else (model, JSON writer, date conversion after Howard Hinnant's
public-domain algorithm, line parser) is new code.

## License

Licensed under either of MIT or Apache-2.0 at your option.
