# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Specifications consulted (cited, not copied):

- Semantic Versioning 2.0.0, https://semver.org/spec/v2.0.0.html (CC BY 3.0). The version
  strings used as examples in §2, §9, §10 and §11 appear as test vectors.
- OSV schema 1.9.3, https://ossf.github.io/osv-schema/ (repository license Apache-2.0).
  The events of its range examples appear as test vectors. The algorithm is implemented
  independently.

Implementations read to compare behaviour (no code copied): `osv/impact.py` and
`osv/ecosystems/_ecosystems.py` in google/osv.dev (Apache-2.0),
`guidedremediation/internal/vulns/vulns.go` in google/osv-scalibr (Apache-2.0).
