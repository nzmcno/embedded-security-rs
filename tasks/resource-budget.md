# Task resource-budget

- Capability: resource-budget (P2)
- Owner (agent id): agent-23
- Decision: CREATE `embedded-sec-resource-budget` (zero runtime dependencies; portable-atomic feature deferred as future work)
- Package path: `crates/embedded-sec-resource-budget/`
- Files authored: Cargo.toml, src/{lib,error,budget,meter,counter,registry,rate}.rs, tests/{api,properties}.rs, examples/session_budget.rs, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md, .gitignore; `specifications/resource-budget.md`
- Tests authored: boundaries (0/1/max) for every type; failed operations leave state unchanged; nested sub-budget charging; deadline boundaries + backwards clock; registry names/duplicates/capacity/foreign ids/snapshot; token bucket refill, cap, partial progress, huge jumps, backwards clock, retry estimate; proptest invariants.
- Static review findings: see `reports/agent-23.md`.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: compile/test; evaluate a portable-atomic shared counter for ISR use.
