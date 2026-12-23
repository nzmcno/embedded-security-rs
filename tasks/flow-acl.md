# Task flow-acl

- Capability: flow-acl (P2) — first-match allow/deny evaluation of observed flow tuples and static rule-set analysis
- Owner (agent id): agent-36
- Decision: CREATE (no runtime dependencies)
- Package path: `crates/embedded-sec-flow-acl/`
- Specification: `specifications/flow-acl.md`
- Files authored: 30 (Cargo.toml; src/{lib,analysis,decimal,error,flow,net,parser,ports,relation,rule,ruleset}.rs; tests/{analysis,evaluation,parser,properties}.rs; examples/classify_flows.rs; fuzz/Cargo.toml + fuzz_targets/parse_rules.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/design.md, docs/validation.md)
- Tests authored: 37 unit tests in `src/`; 47 integration tests (11 evaluation, 14 analysis, 11 parser, 11 proptest properties); 1 fuzz target
- Static review findings: see `reports/agent-36.md`
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator review and commit; a later phase runs the commands in `docs/validation.md`
