# Task mqtt-policy

- Capability: mqtt-policy (P1) — analyze supplied MQTT metadata and configuration
- Owner (agent id): agent-15
- Decision: CREATE (no runtime dependencies)
- Package path: `crates/embedded-sec-mqtt-policy/`
- Specification: `specifications/mqtt-policy.md`
- Files authored: 30 (Cargo.toml; src/{lib,error,wire,types,header,topic,packet,finding,validate,policy,monitor}.rs; tests/{common/mod,packets,policy,robustness}.rs; examples/session_audit.rs; fuzz/Cargo.toml + fuzz_targets/parse_packet.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/design.md, docs/validation.md)
- Tests authored: 48 unit tests in src modules; 47 integration tests (31 decoding/validation with hand-encoded packets and byte comments, 11 policy/monitor, 4 proptest + 1 prefix sweep); 1 fuzz target
- Static review findings: see `reports/agent-15.md`
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator review/commit; later phase runs `docs/validation.md` commands; consider bounded MQTT 5.0 property decoding behind a feature
