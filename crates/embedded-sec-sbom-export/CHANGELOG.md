# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- CycloneDX 1.6 JSON and SPDX 2.3 tag-value writers over one borrowed inventory.
- Static review: `<text>` inside a description or license text is now an error in SPDX output,
  because the SPDX Java reader refuses such a document.
