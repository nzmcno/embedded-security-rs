# Task ndp-observation

- Capability: ndp-observation (P2)
- Owner (agent id): agent-29
- Decision: CREATE (dependency-free RFC 4861 reader + validation + bounded observation layer)
- Package path: `crates/embedded-sec-ndp-observation/`
- Specification: `specifications/ndp-observation.md`
- Files authored: 30 (Cargo.toml, src/{lib,error,mac,addr,checksum,message,option,validate,finding,state,monitor}.rs, tests/{common/mod,parse,monitor,properties}.rs, examples/watch_segment.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/observe_ndp.rs, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md, .gitignore)
- Tests authored: 28 unit tests; 72 integration tests (`tests/parse.rs` 34, `tests/monitor.rs` 38) with byte-commented synthetic fixtures for RS, RA (all ten option kinds), NS, DAD NS, NA, Redirect; every truncation prefix; every option rule; hand-derived checksum known answers (0x7d35, 0x7a2b) with the one's-complement arithmetic in comments; every validation rule on/off and rule order; every finding kind on/off; eviction and expiry boundaries (neighbour TTL, router TTL, prefix valid lifetime, DAD window, flip-flop window); output overflow; 5 proptest properties; fuzz target `observe_ndp`.
- Static review findings: see `reports/agent-29.md`.
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator commit; later validation and fuzzing per `crates/embedded-sec-ndp-observation/docs/validation.md`.
