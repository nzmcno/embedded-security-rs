# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23 (`license` field of the 1.12.0 manifest; host-only) |
| serde_json | dev, fuzz | 1 | MIT OR Apache-2.0 | https://crates.io/crates/serde_json | 2026-12-23 (`license` field of the 1.0.157 manifest; host-only) |
| libfuzzer-sys | fuzz | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Specifications consulted (cited, not copied):

- CycloneDX 1.6 JSON schema (Apache-2.0). https://github.com/CycloneDX/specification/blob/1.6/schema/bom-1.6.schema.json
- SPDX Specification 2.3 (CC-BY-3.0), clauses 5-7, 10, 11 and Annexes D and F. https://spdx.github.io/spdx-spec/v2.3/
- ECMA-427 Package-URL, clause 5 and Annex C. https://github.com/package-url/purl-spec/tree/main/docs/specification/standard
- RFC 8259 section 7 (JSON strings), RFC 3339 section 5.6 (timestamps), RFC 3986 section 2 (URI characters). https://www.rfc-editor.org/

Four valid purls and the `LicenseRef` samples in unit tests are the short examples printed in
those specifications. Everything else in tests is synthetic.
