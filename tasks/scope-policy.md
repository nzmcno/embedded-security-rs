# Task scope-policy

- Capability: scope-policy (P0)
- Owner (agent id): agent-08
- Decision: CREATE
- Package path: crates/embedded-sec-scope-policy/
- Files authored: 24 in the package (Cargo.toml, src/{lib,error,net,link,dns,target,scope,enforcer}.rs, tests/enforcement.rs, examples/guardrail.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/parse_scope_text.rs, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES, docs/design.md, docs/validation.md, .gitignore) + specifications/scope-policy.md
- Tests authored: CIDR /0 /1 /24 /31 /32 /127 /128, host bits, prefix range, parse ambiguities; MAC/OUI prefixes; DNS label/name length limits and label-aware suffix; window boundaries; deny precedence incl. IPv4-mapped bypass attempt; operation/byte budget exhaustion and overflow; token bucket refill, backwards clock, saturation; bucket table full + reclamation; B=0; check purity; proptest (parsers never panic, CIDR vs reference, consumption never exceeds budget); fuzz target for text parsers.
- Static review findings: see reports/agent-08.md
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run docs/validation.md commands; consider budget-state snapshot API.
