# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| subtle | runtime | 2.6 (default-features = false) | BSD-3-Clause | https://github.com/dalek-cryptography/subtle | 2026-12-19, `license` field of local subtle-2.6.1/Cargo.toml |
| sha2 | runtime, optional (`sha2`) | 0.10 (default-features = false) | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.9 read on docs.rs |
| digest (via sha2) | transitive | 0.10.7 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | 2026-12-19, local digest-0.10.7/Cargo.toml |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

Further transitive dependencies of `sha2` 0.10 (`cfg-if`, `cpufeatures` on
x86/aarch64 hosts only, `block-buffer`, `crypto-common`, `generic-array`,
`typenum`, `version_check`) are permissively licensed per their crates.io
metadata; not individually inspected (UNVERIFIED).

Specifications and algorithms consulted (cited, not copied):

- RFC 3339 (date/time format), RFC 8785 (JSON Canonicalization Scheme),
  RFC 7493 (I-JSON), RFC 8259 (JSON).
- Howard Hinnant, "chrono-Compatible Low-Level Date Algorithms",
  http://howardhinnant.github.io/date_algorithms.html — `civil_from_days`,
  placed in the public domain by the author; independently re-implemented.
- GNU coreutils `sha256sum` documentation for the text line format
  (behaviour only; no code consulted).
