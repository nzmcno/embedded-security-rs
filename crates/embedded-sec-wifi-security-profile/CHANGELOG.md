# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `parse_rsne` (IEEE 802.11-2020 clause 9.4.2.24), `parse_wpa_ie`, bounded `SuiteList`, `CipherSet` / `AkmSet`.
- `classify` → `SecurityProfile`; `assess` → `Assessment<N>` under `SecurityPolicy`.
- Unit, integration (hand-derived RSNE vectors), proptest and fuzz targets authored (not executed).
- Static review (reviewer-04): intra-doc links to `assess` disambiguated (`fn@`); no code changes.
