# Task coap-policy

- Capability: coap-policy (P1) — validate CoAP metadata and options
- Owner (agent id): agent-15
- Decision: CREATE (no runtime dependencies)
- Package path: `crates/embedded-sec-coap-policy/`
- Specification: `specifications/coap-policy.md`
- Files authored: 28 (Cargo.toml; src/{lib,error,header,option,message,finding,validate,policy,monitor}.rs; tests/{common/mod,messages,policy,robustness}.rs; examples/datagram_audit.rs; fuzz/Cargo.toml + fuzz_targets/parse_message.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/design.md, docs/validation.md)
- Tests authored: 30 unit tests in src modules; 25 integration tests (13 parsing/validation with hand-encoded datagrams, 8 policy/monitor, 3 proptest + 1 prefix sweep); 1 fuzz target
- Static review findings: see `reports/agent-15.md`
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator review/commit; later phase runs `docs/validation.md` commands; consider token-aware Observe tracking
