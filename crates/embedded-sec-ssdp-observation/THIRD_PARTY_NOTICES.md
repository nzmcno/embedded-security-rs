# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz (separate crate in `fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies. No third-party code is copied into this package.

Specifications consulted (cited, not copied):

- UPnP Device Architecture 2.0, clause 1 "Discovery" (Open Connectivity Foundation) — paraphrased.
- RFC 9110 §5.6.2 (tokens), §9.1 (methods); RFC 9111 §5.2 (Cache-Control); RFC 9112 §2–§5 (message syntax, obs-fold).
- RFC 3986 §3 (URI syntax subset); RFC 4122 §3 (UUID text form).
- RFC 1918, RFC 1122 §3.2.1.3, RFC 3927, RFC 6598, RFC 5771, RFC 919 (address classes).
- RFC 5737 (documentation addresses used in fixtures).
