# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz (separate crate in `fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Specifications consulted (cited, not copied):

- RFC 1035 — Domain names: implementation and specification (§2.3.4, §3.1, §3.3.14, §4.1).
- RFC 2782 — DNS SRV RR.
- RFC 6762 — Multicast DNS (§3, §4, §5.4, §9, §10.1, §10.2, §17, §18).
- RFC 6763 — DNS-Based Service Discovery (§4, §6, §7.1, §9).
- RFC 6891 §5 — extended label types (reserved prefixes).
- RFC 5737 / RFC 3849 — documentation address ranges used in fixtures.
- FNV-1a hash parameters (public domain description by Fowler, Noll and Vo).
