# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Modbus TCP MBAP and RTU ADU parsing, CRC-16/MODBUS, PDU field validation.
- `Observer` with read-only `ObservationPolicy`, bounded request/response pairing and
  per-unit exception-storm windows. Typed findings.
- Unit, integration and property tests, plus a cargo-fuzz target `modbus_frames` (all authored, none run).
- Static review (reviewer-08): `FieldIssue` now implements `core::error::Error`.
