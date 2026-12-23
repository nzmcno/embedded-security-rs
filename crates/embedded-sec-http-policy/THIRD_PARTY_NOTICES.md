# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| `httparse` | optional (feature `httparse`) | `1.10.1`, `default-features = false` | MIT OR Apache-2.0 | https://crates.io/crates/httparse (seanmonstar/httparse) | 2026-12-19, local `~/.cargo/registry/src/*/httparse-1.10.1/Cargo.toml` (`license = "MIT OR Apache-2.0"`, edition 2018, no `rust-version` declared); API verified in `src/lib.rs`; LICENSE files not re-read |
| `proptest` | dev only | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy); it declares `rust-version` 1.88, which affects host tests only |
| `libfuzzer-sys` | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

Specifications consulted (cited, not copied): RFC 9110 §5.1 (field names), §10.2.4 (Server); RFC 6797 §6.1, §8.1 (HSTS); RFC 6265 §4.1, §5.2, §5.3 (cookies); draft-ietf-httpbis-rfc6265bis (SameSite, `__Host-`/`__Secure-` prefixes; draft status, section numbers may shift); W3C Content Security Policy Level 3 §2.2, §6.7 (policy syntax, nonce/hash and `'unsafe-inline'`); W3C Referrer Policy (token list, last-valid-token rule); WHATWG Fetch (X-Content-Type-Options, CORS credentials); RFC 7034 (X-Frame-Options).
