# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| serde | optional (`serde`), derive only | `1` | MIT OR Apache-2.0 | https://github.com/serde-rs/serde | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.0.230 read (local copy) |
| proptest | dev-dependency | `1` | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only (`fuzz/`) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No code was copied from any dependency or tool.

Specifications consulted (cited, not copied):

- RFC 4632 (CIDR), RFC 4291 section 2.3 (IPv6 prefix notation), RFC 4291 section 2.5.5.2 (IPv4-mapped IPv6).
- RFC 1035 section 2.3.1, RFC 1123 section 2.1, RFC 4343 (DNS name syntax and case insensitivity),
  RFC 3696 section 2 (top-level labels are not all-numeric).
- RFC 5737 / RFC 3849 (documentation address ranges), RFC 2606 (`.test`) for synthetic examples.
- IEEE 802 EUI-48 structure (OUI = first 24 bits; locally administered bit) — structure only.
- Bluetooth Core Specification Vol 6, Part B, 1.3 (public vs random device address) — cited only.
- FNV-1a hash (public-domain algorithm description by Fowler, Noll, Vo), used as a non-cryptographic table key.
