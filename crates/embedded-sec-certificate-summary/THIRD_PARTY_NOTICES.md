# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| `sha2` | optional (feature `fingerprint`), dev | `0.10.9`, `default-features = false` | MIT OR Apache-2.0 | https://crates.io/crates/sha2 (RustCrypto/hashes) | 2026-12-19, crates.io metadata and local `~/.cargo/registry/src/*/sha2-0.10.9/Cargo.toml` (`license = "MIT OR Apache-2.0"`); LICENSE files not re-read |
| `proptest` | dev only | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-19, local `proptest-1.12.0/Cargo.toml` (`license = "MIT OR Apache-2.0"`); note 1.12.0 declares `rust-version = 1.88` (dev-only, does not affect the library MSRV) |
| `libfuzzer-sys` | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-19, crates.io metadata for 0.4.10 only (LICENSE files not inspected) |

Transitive dependencies of `sha2` 0.10.9 (`digest` 0.10.7, `block-buffer`, `crypto-common`, `generic-array` 0.14, `cfg-if`, `cpufeatures`) are RustCrypto/MIT OR Apache-2.0 per their crates.io metadata; not individually re-verified.

Specifications consulted (cited, not copied):

- RFC 5280 — Internet X.509 PKI Certificate and CRL Profile (§4.1, §4.1.2.x, §4.2.1.3, §4.2.1.6, §4.2.1.9, §4.2.1.12).
- ITU-T X.690 (08/2015) — BER/DER encoding rules (§8.1.2, §8.1.3, §8.3, §8.6, §8.19, §10.1, §11.1).
- RFC 3279, RFC 4055, RFC 5480, RFC 5758, RFC 8410 — algorithm and curve OIDs.
- SEC 2 v2 §A.2.1 — secp256k1 OID.
- H. Hinnant, "chrono-Compatible Low-Level Date Algorithms" (public domain description) — days-from-civil method, re-derived.
