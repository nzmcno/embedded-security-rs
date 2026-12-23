# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only (`fuzz/`) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies. No third-party code is copied into this package.

Specifications consulted (cited, not copied):

- RFC 951 — Bootstrap Protocol (BOOTP)
- RFC 1542 — Clarifications and extensions for BOOTP (relay, flags)
- RFC 2131 — Dynamic Host Configuration Protocol (§2 format and flags, §3 magic cookie and option 53, §3.3 infinite lease, §4.1 option overload order, §4.3.1, §4.4.5 T1/T2, Table 3)
- RFC 2132 — DHCP options and BOOTP vendor extensions (§3.1–§3.17, §9.1–§9.14)
- RFC 3021 — 31-bit prefixes on point-to-point links
- RFC 3396 — Encoding long options in DHCPv4
- RFC 5737 — documentation addresses used in fixtures
