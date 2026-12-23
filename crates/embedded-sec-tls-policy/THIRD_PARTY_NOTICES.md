# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| `proptest` | dev only | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy); it declares `rust-version` 1.88, which affects host tests only |

No runtime dependencies.

Data sources (facts transcribed, not copied as creative expression):

- IANA TLS Cipher Suites registry, https://www.iana.org/assignments/tls-parameters/tls-parameters-4.csv (downloaded 2026-12-19).
- IANA TLS Supported Groups registry, https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv (2026-12-19).
- IANA TLS SignatureScheme registry, https://www.iana.org/assignments/tls-parameters/tls-signaturescheme.csv (2026-12-19).

Specifications consulted (cited, not copied): RFC 6176, RFC 7568, RFC 8996 (protocol deprecations); RFC 7465 (RC4); RFC 9325 (BCP 195 TLS recommendations); RFC 9155 (MD5/SHA-1 signatures); RFC 5246 §7.4.1.4.1 and Appendix A.5; RFC 8446; RFC 8422; RFC 7919; RFC 7301 §3.1 (ALPN); RFC 6066 §3 (SNI); RFC 5280 §4.1.2.5; RFC 6125 §6.4; RFC 9525 §6.3; RFC 1035 §2.3.4; RFC 6151; RFC 6194; CA/Browser Forum Baseline Requirements (398-day default only; not normative here).
