# Changelog

## Unreleased

- Changed (followup-02): `STATE_CHANGING_DIAGNOSTICS` now also lists FC 8 sub-function 0x0003 (Change ASCII Input Delimiter); its type changes from `[u16; 4]` to `[u16; 5]`. The list was re-checked against the full Application Protocol V1.1b3 §6.8.1 table and documented on the constant. Added unit and integration tests.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Modbus TCP MBAP and RTU ADU parsing, CRC-16/MODBUS, PDU field validation.
- `Observer` with read-only `ObservationPolicy`, bounded request/response pairing and
  per-unit exception-storm windows. Typed findings.
- Unit, integration and property tests, plus a cargo-fuzz target `modbus_frames` (all authored, none run).
- Static review (reviewer-08): `FieldIssue` now implements `core::error::Error`.
