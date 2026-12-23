# Task auth-throttle

- Capability: auth-throttle (P2) — throttling and lockout state machine for a device's own login, PIN or pairing surface, with caller-persisted state that survives power cycles
- Owner (agent id): agent-44
- Decision: CREATE (no runtime dependencies)
- Package path: `crates/embedded-sec-auth-throttle/`
- Specification: `specifications/auth-throttle.md`
- Files authored: 26 (Cargo.toml; src/{lib,clock,error,policy,record,throttle}.rs; tests/{encoding,policy,power_cut,properties,state_machine}.rs; examples/guarded_login.rs; fuzz/Cargo.toml + fuzz_targets/decode_record.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/design.md, docs/validation.md)
- Tests authored: 17 unit tests in `src/` (2 of them proptest properties); 57 integration tests (23 state machine, 12 policy, 10 power cut, 7 encoding, 5 proptest properties); 5 doc tests (1 `compile_fail`); 1 fuzz target
- Static review findings: see `reports/agent-44.md`
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent review, then commit; a later phase runs the commands in `docs/validation.md`
