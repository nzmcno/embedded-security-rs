# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| hmac | optional (`pseudonymize`) | 0.12 | MIT OR Apache-2.0 | https://crates.io/crates/hmac (https://github.com/RustCrypto/MACs) | 2026-12-19, crates.io API metadata for 0.12.1; `license = "MIT OR Apache-2.0"` and `digest = { version = "0.10.3", features = ["mac"] }`, no `default` feature, confirmed from docs.rs `Cargo.toml.orig` of 0.12.1 by reviewer-01 (license file itself not inspected: UNVERIFIED) |
| sha2 | optional (`pseudonymize`) | 0.10 | MIT OR Apache-2.0 | https://crates.io/crates/sha2 (https://github.com/RustCrypto/hashes) | 2026-12-19, local registry source 0.10.9 Cargo.toml |
| zeroize | optional (`pseudonymize`) | >=1.6, <1.9 | Apache-2.0 OR MIT | https://crates.io/crates/zeroize (https://github.com/RustCrypto/utils) | 2026-12-19, crates.io API metadata for 1.8.2 (license file at that version not inspected: UNVERIFIED) |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-19, local registry source 1.12.0 Cargo.toml |

Transitive (via `hmac`/`sha2` 0.10 generation, feature `pseudonymize` only). License fields read from local registry `Cargo.toml` files on 2026-12-19 by static reviewer reviewer-01 (license files not inspected; exact resolved versions UNVERIFIED until `cargo tree`):

| Crate | Pulled in by | Local version read | SPDX (Cargo.toml `license`) |
|---|---|---|---|
| `digest` 0.10 | `hmac`, `sha2` | 0.10.7 | MIT OR Apache-2.0 |
| `subtle` 2.x | `digest` feature `mac` (enabled by `hmac 0.12`) | 2.6.1 | **BSD-3-Clause** |
| `crypto-common` 0.1 | `digest` | 0.1.6 | MIT OR Apache-2.0 |
| `generic-array` 0.14 | `crypto-common`, `block-buffer` | 0.14.7 | **MIT** |
| `version_check` 0.9 | build-dependency of `generic-array` | 0.9.5 | MIT/Apache-2.0 |
| `typenum` 1 | `crypto-common` | 1.20.1 | MIT OR Apache-2.0 |
| `block-buffer` 0.10 | `digest` (default `core-api`) | 0.10.4 | MIT OR Apache-2.0 |
| `cfg-if` 1 | `sha2` | 1.0.5 | MIT OR Apache-2.0 |
| `cpufeatures` 0.2 | `sha2` (x86/x86_64/aarch64 targets only) | 0.2.17 | MIT OR Apache-2.0 |

`subtle` (BSD-3-Clause) and `generic-array` (MIT only) are not dual-licensed; both are permissive and compatible with distributing this package under MIT OR Apache-2.0, but their notices must be preserved in binary distributions that include them. `cpufeatures` may pull `libc` on some host targets (not reviewed; never on the embedded targets).

Specifications consulted (cited, not copied):

- IEEE Std 802-2014, clause 8 (MAC address format; Individual/Group and Universal/Local bits) — paraphrased.
- IEEE Std 802.11-2020, clause 9.4.2.2 (SSID element, 0–32 octets) — paraphrased.
- RFC 2104 (HMAC) and FIPS 180-4 (SHA-256) — implemented by the RustCrypto dependencies, not by this package.
