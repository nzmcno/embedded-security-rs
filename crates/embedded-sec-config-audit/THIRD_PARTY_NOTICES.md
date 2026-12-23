# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| subtle | runtime (`default-features = false`) | 2.5 (API verified against 2.6.1) | BSD-3-Clause | https://crates.io/crates/subtle , https://github.com/dalek-cryptography/subtle | 2026-12-19, local source subtle-2.6.1 `Cargo.toml` (`license = "BSD-3-Clause"`, `#![no_std]`, default features `std`,`i128` disabled here) |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy); it declares `rust-version` 1.88, which affects host tests only |
| libfuzzer-sys | fuzz (separate package) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

BSD-3-Clause requires retaining the copyright notice and license text in source and
binary redistributions of `subtle`; downstream firmware must ship that notice.

Specifications and references consulted (cited, not copied):

- Espressif ESP-IDF Kconfig reference, ESP32-S3, v5.3 and stable (v6.1.1), checked 2026-12-19 (option names only).
- `esp-idf-kconfig` v3.15.0 (Apache-2.0), `esp_kconfiglib/core.py` and `constants.py`, read on 2026-12-23 for the
  behaviour of the reader and the two marker lines; no code copied.
- RFC 8259 JSON (§7 string escaping).
