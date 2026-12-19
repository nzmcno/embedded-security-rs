# Changelog

## Unreleased

- README and rustdoc: `NTP-ZERO-TRANSMIT` applies to non-KoD packets of any
  mode, matching the code (reviewer-21 open item). Docs only.

## 0.1.0 — unreleased

- Initial experimental source: NTPv3/v4 header decoding (modes 0–5), mode 6
  control and mode 7 private header decoding, Kiss-o'-Death recognition,
  extension field / MAC classification by length, 32.32 / 16.16 fixed-point
  types with era-aware Unix conversion, overflow-safe offset/delay, `assess`
  with findings and caller policy.
- Not compiled, tests not run, hardware compatibility unverified.
