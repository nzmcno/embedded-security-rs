# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| etherparse | optional (feature `etherparse`), `default-features = false` | `0.21` (API verified against 0.21.1) | MIT OR Apache-2.0 | https://github.com/JulianSchmid/etherparse , https://crates.io/crates/etherparse | 2026-12-23: Cargo.toml and README of 0.21.1 read on docs.rs; the package contains no licence file, only the declaration |
| arrayvec (transitive via etherparse) | optional, `default-features = false` | `^0.7.2` | MIT OR Apache-2.0 | https://crates.io/crates/arrayvec | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.7.6 read on docs.rs |
| proptest | dev-dependency only | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |

No third-party code is copied into this package.

Specifications consulted (cited, not copied):

- RFC 9293 §3.1 (TCP header, control bits), RFC 3168 §23.2 (ECE/CWR bits).
- IANA "Assigned Internet Protocol Numbers" (1 ICMP, 6 TCP, 17 UDP, 58 IPv6-ICMP).
- RFC 791 §3.1 (IPv4 header, checksum) and RFC 8200 §3 (IPv6 header) for synthetic test fixtures.
- RFC 5737 / RFC 3849 documentation address ranges for fixtures.
