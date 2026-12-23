# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `analyze` for frame formats A and B and for frames without CRCs; `probe_framing`; `crc16`.
- Link layer, extended link layer, authentication and fragmentation layer, transport header.
- `Protection` and findings for one frame.
- `Tracker` for weaker protection, repeated and decreasing numbers, known and unknown meters.
- Feature `pseudonymize`.
- After the independent review: message counters are compared per key; mode 13 needs complete TLS records;
  modes 5 and 7 with an impossible length are `Unknown`; a later fragment without a code no longer says that
  there is no authentication.
