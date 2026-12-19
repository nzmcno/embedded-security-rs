# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency (host tests only) | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | UNVERIFIED at exact resolved version (crates.io metadata states MIT OR Apache-2.0); checked 2026-12-19 |
| libfuzzer-sys | fuzz harness only (`fuzz/`, separate package) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | UNVERIFIED at exact resolved version; bundles LLVM libFuzzer (NCSA). Not linked into the library |

No runtime dependencies.

Specifications consulted (cited, not copied):

- IEEE Std 802.11-2020, clause 9.4.2.1 (element format, Element ID and Element ID Extension values), clause 9.4.2.2 (SSID, maximum 32 octets), clause 9.4.2.4 (DSSS Parameter Set), clause 9.3.3 (Beacon and Probe Response frame body element order). Paraphrased; clause numbers should be re-verified against the purchased standard text.
- RFC 8110 (Opportunistic Wireless Encryption) for the OWE Diffie-Hellman Parameter extension element.

Projects reviewed for gap analysis only (no code copied): `ieee80211` 0.5.9, `libwifi` 0.5.0, `radiochron` 0.6.0, `packet-dissector-ieee80211` 0.6.3 (all MIT OR Apache-2.0).
