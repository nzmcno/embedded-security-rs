# Task can-observation

- Capability: can-observation (P1)
- Owner (agent id): agent-13
- Decision: CREATE (portable statistics/policy). `embedded-can` 0.4 (MIT OR Apache-2.0) is
  REUSED as an optional adapter (feature `embedded-can`). A real bus needs EXTERNAL_HARDWARE
  (controller + transceiver; ESP32-S3 TWAI is classic CAN only).
- Package path: crates/embedded-sec-can-observation/
- Files authored: 26 in the package (Cargo.toml, 11 src modules including the adapter, 2 integration test
  files, 1 example, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES,
  LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md, .gitignore), plus
  specifications/can-observation.md.
- Tests authored: about 38 unit tests (3 behind feature `embedded-can` with a mock
  `embedded_can::Frame`), 11 integration tests, 3 proptest properties, 1 doc test. Coverage: ID bounds,
  full DLC table, FNV-1a vector, hand-derived bit lengths/durations, interval/period/DLC/payload
  statistics, strict tolerance boundary, non-monotonic timestamps, table exhaustion (N = 0, 2),
  bus load, error bursts, ISO fault-confinement thresholds and transitions.
- Static review findings: see reports/agent-13.md.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: compile/test per docs/validation.md (including `--features embedded-can`).
  A separate ESP32-S3 TWAI listen-only adapter package would supply `FrameMeta` and status.
