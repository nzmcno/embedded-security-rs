# Third-party notices

No runtime dependencies.

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| `proptest` | dev only | `1`, `default-features = false`, `std` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy); it declares `rust-version` 1.88, which affects host tests only |
| `libfuzzer-sys` | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

Specifications consulted (cited, not copied):

- RFC 5280 (§4.1.2.2, §4.1.2.4, §4.1.2.5, §4.2.1.1, §4.2.1.6, §4.2.1.13, §5, §6.3.3) and its errata; RFC 10007 (amends §6.3.3).
- ITU-T X.690 (08/2015): BER/DER encoding rules.
- RFC 3279, RFC 4055, RFC 5758, RFC 8410: signature algorithm OIDs. RFC 6151, RFC 9155: weak hash functions.
- H. Hinnant, "chrono-Compatible Low-Level Date Algorithms" (public domain description): days-from-civil method, re-derived.

The DER reader follows the design of `embedded-sec-certificate-summary` in this repository (same authors and license).
