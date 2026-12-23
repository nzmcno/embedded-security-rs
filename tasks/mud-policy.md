# Task mud-policy

- Capability: mud-policy (P2) — model of RFC 8520 MUD files, findings about the file, evaluation of observed flows
- Owner (agent id): agent-41
- Decision: CREATE (no runtime dependencies)
- Package path: `crates/embedded-sec-mud-policy/`
- Specification: `specifications/mud-policy.md`
- Files authored: 26 (Cargo.toml; src/{lib,acl,analysis,evaluate,file,finding,flow,network,resolve,text}.rs; tests/{analysis,evaluation,properties}.rs; examples/check_light_bulb.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/design.md, docs/validation.md)
- Tests authored: 30 unit tests in `src/`; 42 integration tests (25 evaluation, 12 analysis, 5 proptest properties); 3 doc tests; no fuzz target (the crate parses no bytes)
- Static review findings: see `reports/agent-41.md`
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator review and commit; a later phase runs the commands in `docs/validation.md`
