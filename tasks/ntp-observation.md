# Task ntp-observation

- Capability: ntp-observation (P1)
- Owner (agent id): agent-12
- Decision: CREATE (dependency-free NTP decoder + fixed-point offset/delay + findings; no network I/O)
- Package path: `crates/embedded-sec-ntp-observation/`
- Specification: `specifications/ntp-observation.md`
- Files authored: 21 (Cargo.toml, src/{lib,error,packet,time,analyze}.rs, tests/ntp.rs, examples/assess.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/parse_and_assess.rs, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md, .gitignore)
- Tests authored: about 35 unit/integration tests (byte-commented v4 server response, truncation per mode, LI/mode bits, KoD codes, MAC/crypto-NAK/extension-field framing and bounded walk, mode 6/7 headers incl. monlist, Unix/era KATs incl. 2036 rollover, hand-derived offset 0.25 s / delay 1.5 s, rollover exchange, saturating delay, origin mismatch, spoofed KoD, stratum 0/1/15/16/200, LI=3, zero timestamps, root distance and offset threshold boundaries, negative delay) + 2 proptests + 1 fuzz target.
- Static review findings: see `reports/agent-12.md`.
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator commit; cross-check arithmetic against an independent implementation and confirm mode 6/7 opcode/request codes during validation.
