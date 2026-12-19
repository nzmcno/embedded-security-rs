# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| `subtle` | normal (`default-features = false`) | `2.5` (2.6.1 inspected) | BSD-3-Clause | https://github.com/dalek-cryptography/subtle | 2026-12-19, `LICENSE` file of 2.6.1 in local cargo registry; `Cargo.toml` `license = "BSD-3-Clause"` |
| `proptest` | dev only | `1` | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | UNVERIFIED (dev-only; not inspected at exact version) |
| `libfuzzer-sys` | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | UNVERIFIED (fuzz-only; not inspected) |

`subtle` notice: Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence; Copyright (c) 2016-2024 Isis Agora Lovecruft. Redistributed under the BSD-3-Clause terms; the full license text ships with the `subtle` crate source.

Specifications consulted (cited, not copied): ITU-T X.690 (BER), RFC 1157, RFC 1901, RFC 2578, RFC 3411, RFC 3412, RFC 3414, RFC 3416, RFC 3417, RFC 5591, RFC 5612 (documentation enterprise number used in fixtures).
