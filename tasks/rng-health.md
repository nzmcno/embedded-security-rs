# Task rng-health

- Capability: rng-health (P2) — streaming SP 800-90B section 4.4 health tests for raw noise samples, with start-up phase and latched failure
- Owner (agent id): agent-39
- Decision: CREATE (no runtime dependencies)
- Package path: `crates/embedded-sec-rng-health/`
- Specification: `specifications/rng-health.md`
- Files authored: 21 (Cargo.toml; src/{lib,config,cutoff,error,monitor,upward}.rs; tests/{monitor,properties}.rs; examples/gate_samples.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/design.md, docs/validation.md)
- Tests authored: 34 unit tests in `src/`; 31 integration tests (23 behaviour, 8 proptest properties); 1 doc test; no fuzz target (no byte format)
- Static review findings: see `reports/agent-39.md`
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent review, then commit; a later phase runs the commands in `docs/validation.md`
