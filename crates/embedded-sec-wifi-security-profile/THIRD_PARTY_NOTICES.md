# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency (host tests only) | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | UNVERIFIED at exact resolved version (crates.io metadata for 1.12.0 states MIT OR Apache-2.0); checked 2026-12-19 |
| libfuzzer-sys | fuzz harness only (`fuzz/`, separate package) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | UNVERIFIED at exact resolved version (crates.io metadata for 0.4.13); bundles LLVM libFuzzer (NCSA). Not linked into the library |

No runtime dependencies.

Specifications consulted (cited and paraphrased, not copied):

- IEEE Std 802.11-2020: clause 9.4.2.24 (RSNE layout, field defaults), 9.4.2.24.2 / 9.4.2.24.3 (cipher and AKM suite selector values), RSN Capabilities bit positions (MFPR bit 6, MFPC bit 7), clause 9.4.1.4 (Capability Information, Privacy bit). Sub-clause numbers other than 9.4.2.24 should be re-verified against the standard text.
- Wi-Fi Alliance WPA3 Specification (WPA3-Personal / WPA3-Enterprise only and transition modes; 192-bit mode) — paraphrased; version to be pinned during validation.
- Wi-Fi Alliance WPA specification (pre-RSN WPA element, OUI 00-50-F2 type 1) — paraphrased.
- Wi-Fi Alliance Opportunistic Wireless Encryption specification (OWE Transition Mode element, OUI 50-6F-9A type 0x1C) and RFC 8110 — paraphrased; value to be verified.

Projects reviewed for gap analysis only (no code copied): `ieee80211` 0.5.9, `libwifi` 0.5.0, `radiochron` 0.6.0 (all MIT OR Apache-2.0).
