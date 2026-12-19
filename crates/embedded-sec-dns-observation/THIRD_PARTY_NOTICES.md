# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-19 (crates.io metadata; dev-only, not shipped) |
| libfuzzer-sys | fuzz harness only (`fuzz/`) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | UNVERIFIED at exact version (fuzz-only, not shipped) |

No runtime dependencies. No third-party code is copied into this package.

Specifications consulted (cited, not copied):

- RFC 1035 — Domain names: implementation and specification (§2.3.4, §3.1, §3.2, §3.3, §4.1, §4.1.4, §5.1)
- RFC 2181 — Clarifications to the DNS specification (§8 TTL)
- RFC 2782 — DNS SRV RR
- RFC 3596 — DNS extensions to support IPv6 (§2.2)
- RFC 4035 — DNSSEC protocol modifications (§3.2 AD/CD bits)
- RFC 4343 — DNS case insensitivity clarification
- RFC 6891 — Extension mechanisms for DNS (EDNS(0)) (§5, §6.1, §6.2.5)
- RFC 2606 / RFC 5737 / RFC 3849 — reserved names and documentation addresses used in fixtures
