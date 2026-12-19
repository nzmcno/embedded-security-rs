# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| sha2 | optional (`hash-chain`) | `0.10` (API verified against 0.10.9), default features off | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-19, LICENSE-MIT/LICENSE-APACHE and Cargo.toml inspected in local registry copy `sha2-0.10.9` |
| digest | transitive via sha2 | `0.10.7` (sha2's requirement) | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | 2026-12-19, local registry copy `digest-0.10.7` inspected |
| block-buffer, crypto-common, generic-array, typenum, cfg-if, cpufeatures (x86/aarch64 hosts only) | transitive via sha2/digest | per sha2/digest manifests | MIT OR Apache-2.0 (per crates.io metadata) | crates.io | UNVERIFIED at exact versions |
| serde | optional (`serde`), derive only | `1` | MIT OR Apache-2.0 | https://github.com/serde-rs/serde | 2026-12-19, crates.io metadata; local copy 1.0.230 present |
| proptest | dev-dependency | `1` | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-19, local Cargo.toml 1.12.0 |
| serde_json | dev-dependency (test oracle) | `1` | MIT OR Apache-2.0 | https://github.com/serde-rs/json | 2026-12-19 (reviewer-12): local registry copies 1.0.154 and 1.0.157 present; `Cargo.toml` `license = "MIT OR Apache-2.0"`, `rust-version = "1.71"`. Exact resolved version not pinned |
| libfuzzer-sys | fuzz harness only (`fuzz/`) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | UNVERIFIED at exact version |

API verified against local source: `sha2::{Digest, Sha256}`, `Digest::new`, `Digest::update(impl AsRef<[u8]>)`,
`Digest::finalize() -> Output<Self>`, `Digest::digest` (digest-0.10.7 `src/digest.rs`).

No code was copied from any dependency or tool.

Specifications consulted (cited, not copied):

- RFC 8259 section 7 (JSON string escaping); JSON Lines convention (one object per line).
- FIPS 180-4 / FIPS 180-2 Appendix B.1 (SHA-256 "abc" test vector, used only as a sanity check of the dependency).
