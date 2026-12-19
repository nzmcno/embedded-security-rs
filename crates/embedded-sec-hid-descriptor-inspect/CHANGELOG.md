# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Bounded short/long item tokenizer (`items`).
- Bounded interpreter (`inspect`) with Push/Pop stack, collection nesting, report-ID tracking, per-report bit totals and findings (malformed structure, overflow, keyboard application, vendor-defined pages).
- Static review (reviewer-20, 2026-12-19): `BOOT_KEYBOARD` verified byte-for-byte against HID 1.11 Appendix E.6; `MOUSE` fixture identified as HID 1.11 Appendix E.10 and its provenance corrected; intra-doc links to `inspect` disambiguated; one test variable type annotated. No functional change.
