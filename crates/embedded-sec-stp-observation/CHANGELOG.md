# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `parse_frame` and `parse_bpdu`: configuration, TCN, RST and MST BPDUs with MSTI records; standard, provider bridge and
  PVST+ encapsulation; tolerated format departures as `Deviations`.
- `StpMonitor<T, B>`: root, bridges and topology changes of one segment, 22 kinds of findings, repeat suppression.
- Fuzz target `observe_stp`; property tests.
- Independent review: after a clock step backwards, the lifetime of root information and the wait for `BpduSilence`
  start again instead of lasting until the clock has caught up. README: no topology change announcements on edge
  ports, no upper limit for the number of findings.
