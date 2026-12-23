# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency only | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only (`fuzz/`, not part of the library) | `0.4` | (MIT OR Apache-2.0) AND NCSA (bundles LLVM libFuzzer) | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

The library itself has no non-dev dependencies.

Specifications consulted (cited by title, paraphrased, not copied):

- NFC Forum, "NFC Data Exchange Format (NDEF) Technical Specification".
- NFC Forum, "Text Record Type Definition (RTD-Text)".
- NFC Forum, "URI Record Type Definition (RTD-URI)" — the identifier-code
  prefix table (0x00–0x23) is reproduced as a list of facts.
- NFC Forum, "Smart Poster Record Type Definition".
- NFC Forum, "Type 2 Tag Technical Specification" (TLV blocks).
- IETF RFC 3986 (URI generic syntax), RFC 2046 (media types), RFC 5737 and
  RFC 3849 (documentation address ranges used in tests).
- Wi-Fi Alliance media type name `application/vnd.wfa.wsc` and Bluetooth SIG
  OOB media type names (names only).

Crates reviewed but not used (no code copied): `ndef` 0.7.0 (GPL-3.0-or-later),
`nfc-forum-tags` 0.3.1 (GPL-3.0-or-later), `ndef-rs` 0.2.3 (MIT), `nanondef`
0.0.1 (MIT). See `docs/design.md`.
