# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| sha2 | optional (`hash-chain`) | `0.10` (API verified against 0.10.9), default features off | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-19, LICENSE-MIT/LICENSE-APACHE and Cargo.toml inspected in local registry copy `sha2-0.10.9` |
| digest | transitive via sha2 | `0.10.7` (sha2's requirement) | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | 2026-12-19, local registry copy `digest-0.10.7` inspected |
| block-buffer, crypto-common, typenum, cfg-if, cpufeatures (x86/aarch64 hosts only) | transitive via sha2/digest | per sha2/digest manifests | MIT OR Apache-2.0 | crates.io | 2026-12-23: Cargo.toml and licence files of 0.10.4, 0.1.7, 1.20.1, 1.0.5 and 0.2.17 read |
| generic-array | transitive via block-buffer and crypto-common | per their manifests | MIT (only) | crates.io | 2026-12-23: Cargo.toml and LICENSE of 0.14.7 read |
| serde | optional (`serde`), derive only | `1` | MIT OR Apache-2.0 | https://github.com/serde-rs/serde | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.0.230 read (local copy) |
| proptest | dev-dependency | `1` | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| serde_json | dev-dependency (test oracle) | `1` | MIT OR Apache-2.0 | https://github.com/serde-rs/json | 2026-12-19 (reviewer-12): local registry copies 1.0.154 and 1.0.157 present; `Cargo.toml` `license = "MIT OR Apache-2.0"`, `rust-version = "1.71"`. Exact resolved version not pinned |
| libfuzzer-sys | fuzz harness only (`fuzz/`) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

API verified against local source: `sha2::{Digest, Sha256}`, `Digest::new`, `Digest::update(impl AsRef<[u8]>)`,
`Digest::finalize() -> Output<Self>`, `Digest::digest` (digest-0.10.7 `src/digest.rs`).

No code was copied from any dependency or tool.

Specifications consulted (cited, not copied):

- RFC 8259 section 7 (JSON string escaping); JSON Lines convention (one object per line).
- FIPS 180-4 / FIPS 180-2 Appendix B.1 (SHA-256 "abc" test vector, used only as a sanity check of the dependency).
