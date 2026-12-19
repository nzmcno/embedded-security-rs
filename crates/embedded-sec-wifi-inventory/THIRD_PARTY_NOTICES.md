# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| hmac | optional (`pseudonymize`) | 0.12 | MIT OR Apache-2.0 | https://crates.io/crates/hmac (https://github.com/RustCrypto/MACs) | 2026-12-19, crates.io API metadata for 0.12.1 (license file at that version not inspected: UNVERIFIED) |
| sha2 | optional (`pseudonymize`) | 0.10 | MIT OR Apache-2.0 | https://crates.io/crates/sha2 (https://github.com/RustCrypto/hashes) | 2026-12-19, local registry source 0.10.9 Cargo.toml |
| zeroize | optional (`pseudonymize`) | >=1.6, <1.9 | Apache-2.0 OR MIT | https://crates.io/crates/zeroize (https://github.com/RustCrypto/utils) | 2026-12-19, crates.io API metadata for 1.8.2 (license file at that version not inspected: UNVERIFIED) |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-19, local registry source 1.12.0 Cargo.toml |

Transitive (via `hmac`/`sha2` 0.10 generation, not individually reviewed): `digest 0.10`, `crypto-common 0.1`, `generic-array 0.14`, `typenum`, `block-buffer 0.10`, `cfg-if`, `cpufeatures` (x86/aarch64/loongarch only). All published as MIT OR Apache-2.0 per their crates.io metadata; UNVERIFIED at exact resolved versions.

Specifications consulted (cited, not copied):

- IEEE Std 802-2014, clause 8 (MAC address format; Individual/Group and Universal/Local bits) — paraphrased.
- IEEE Std 802.11-2020, clause 9.4.2.2 (SSID element, 0–32 octets) — paraphrased.
- RFC 2104 (HMAC) and FIPS 180-4 (SHA-256) — implemented by the RustCrypto dependencies, not by this package.
