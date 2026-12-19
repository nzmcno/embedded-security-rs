# Task modbus-observation

- Capability: modbus-observation (P1)
- Owner (agent id): agent-13
- Decision: CREATE (zero-dependency observation/policy crate). `mbus-core` is GPL-3.0/commercial
  (BLOCKED_LICENSE for reuse). `modbus-core` 0.2 is MIT/Apache and no_std but needs MSRV 1.85
  and rejects unknown function codes. `crc` 3.4 needs MSRV 1.83, so CRC-16/MODBUS is implemented
  locally and checked against catalogue value 0x4B37.
- Package path: crates/embedded-sec-modbus-observation/
- Files authored: 29 in the package (Cargo.toml, 10 src modules, 3 integration test files, 1 example,
  fuzz/Cargo.toml + fuzz target, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG,
  THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md,
  .gitignore), plus specifications/modbus-observation.md.
- Tests authored: about 62 unit tests, 25 integration tests, 7 proptest properties, 1 doc test, 1 fuzz
  target. Coverage: CRC catalogue check value and residue, MBAP/RTU length boundaries, quantity
  boundaries 0/1/max/max+1, byte-count and echo pairing, policy findings, broadcast, exception
  storm threshold, pairing eviction/timeout/duplicate, zero-capacity tables, no-panic
  properties.
- Static review findings: see reports/agent-13.md.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: compile and run the commands in docs/validation.md. Confirm MSRV 1.81 and
  measure `size_of::<Observer<16, 32>>()`.
