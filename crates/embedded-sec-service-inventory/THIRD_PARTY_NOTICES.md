# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| serde | optional (`serde` feature), `default-features = false` | 1.0.230 | MIT OR Apache-2.0 | https://crates.io/crates/serde | 2026-12-19 (local registry source `serde-1.0.230/Cargo.toml` and `LICENSE-*`; `core::net::IpAddr` `Serialize` impl in `serde_core-1.0.230/src/ser/impls.rs`, enabled for rustc ≥ 1.77 via `no_core_net` cfg) |
| proptest | dev-dependency | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |

Transitive (optional, via `serde` 1.0.230): `serde_core` `=1.0.230`
(MIT OR Apache-2.0, `rust-version = "1.71"`; checked 2026-12-19 in local
registry `serde_core-1.0.230/Cargo.toml` and `LICENSE-*`).

No code was copied from any dependency or tool.

Specifications consulted (cited, not copied):

- RFC 5952, "A Recommendation for IPv6 Address Text Representation" (via `core`'s `Ipv6Addr` `Display`).
- RFC 5737 (IPv4 documentation addresses `192.0.2.0/24`) and RFC 3849 (IPv6 documentation prefix `2001:db8::/32`) for synthetic fixtures.
- RFC 8259 (JSON) §7 string escaping.
