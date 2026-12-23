# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `parse_frame` and `parse_bpdu`: configuration, TCN, RST and MST BPDUs with MSTI records; standard, provider bridge and
  PVST+ encapsulation; tolerated format departures as `Deviations`.
- `StpMonitor<T, B>`: root, bridges and topology changes of one segment, 22 kinds of findings, repeat suppression.
- Fuzz target `observe_stp`; property tests.
