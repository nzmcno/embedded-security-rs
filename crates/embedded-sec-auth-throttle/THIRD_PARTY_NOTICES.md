# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency | `1` | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only (`fuzz/`) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies. The sources of some rate-limiting crates were read to compare features (see the
specification); no code was copied from them.

Publications consulted (cited and paraphrased, not copied):

- NIST SP 800-63B-4, "Digital Identity Guidelines: Authentication and Authenticator Management", July 2025, sections
  3.1.3, 3.2.2 and 3.2.10. https://pages.nist.gov/800-63-4/sp800-63b.html
- ETSI EN 303 645 V3.1.3 (2024-09), provision 5.1-5.
  https://www.etsi.org/deliver/etsi_en/303600_303699/303645/03.01.03_60/en_303645v030103p.pdf
- CRC-32/ISO-HDLC parameters and check value: public catalogue entry, written from knowledge and tested against the
  published check value 0xCBF43926.
