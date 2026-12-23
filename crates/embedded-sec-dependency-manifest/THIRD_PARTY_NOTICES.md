# Third-party notices

No runtime dependencies.

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy); it declares `rust-version` 1.88, which affects host tests only |
| libfuzzer-sys | fuzz (separate package) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

Specifications consulted (cited, not copied):

- TOML v1.0.0 — https://toml.io/en/v1.0.0 (syntax of the accepted subset).
- SPDX Specification v2.3, Annex D "SPDX License Expressions" — https://spdx.github.io/spdx-spec/v2.3/SPDX-license-expressions/
- The Cargo Book (lockfile `source` schemes `registry+`, `sparse+`, `git+`) — https://doc.rust-lang.org/cargo/

No code was copied from `cargo`, `cargo-lock`, `spdx` or other crates.
