# Task network-baseline

- Capability: network-baseline (P0)
- Owner (agent id): agent-05
- Decision: CREATE
- Package path: `crates/embedded-sec-network-baseline/`
- Specification: `specifications/network-baseline.md`
- Files authored: 20 (Cargo.toml, src/{lib,error,types,baseline,deviation,monitor}.rs, tests/baseline.rs, examples/allowlist.rs, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md, .gitignore)
- Tests authored: unit tests (host matching truth table, membership, buffer drops, dedup keys, fail-open dedup eviction, D = 0); integration tests for every deviation kind, suppression window boundaries and window 0, HostMissing timing / once-per-window / reset by sighting, new-host rate limit and window reset, output overflow, capacity errors, IPv6; proptest "never panics" plus `len + dropped == reported`.
- Static review findings: see `reports/agent-05.md`.
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator commit; later validation per `docs/validation.md`.
