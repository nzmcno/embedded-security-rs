# Task lora-metadata

- Capability: lora-metadata (P1)
- Owner (agent id): agent-19
- Decision: CREATE (zero runtime deps). `lorawan` 0.9.0 (MIT declared, no_std) evaluated and not
  bridged: its parse API needs a crypto factory and a mutable buffer and rejects proprietary/RFU
  types. Target PORTABLE_NO_STD; acquisition is EXTERNAL_HARDWARE (no LoRa radio on ESP32-S3).
- Package path: crates/embedded-sec-lora-metadata/
- Files authored: 25 in the package (Cargo.toml, 8 src modules, 2 integration test files, 1 example,
  fuzz/Cargo.toml + 1 fuzz target, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG,
  THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md, .gitignore),
  plus specifications/lora-metadata.md.
- Tests authored: 24 unit tests, 12 integration tests, 3 proptest properties. Coverage: MHDR/FCtrl
  direction-dependent bits, FPort classes, data minimum and every-prefix truncation, join-request /
  join-accept / 1.1 rejoin lengths, MAC command table (all CIDs × directions, unknown, truncated,
  proprietary), FCnt repeat/decrease/jump/16-bit rollover, 1.1 NFCntDown/AFCntDown separation,
  DevNonce window wrap and eviction, zero capacities, every finding code end to end, Debug redaction.
- Static review findings: see reports/agent-19.md.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: compile/test per crates/embedded-sec-lora-metadata/docs/validation.md; consider an
  optional DevNonce monotonicity check for 1.0.4/1.1.
