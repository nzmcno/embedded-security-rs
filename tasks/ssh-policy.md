# Task ssh-policy

- Capability: ssh-policy (P2) — SSH identification string and KEXINIT parsing from supplied bytes, algorithm policy findings, negotiation
- Owner (agent id): agent-40
- Decision: CREATE (no runtime dependencies)
- Package path: `crates/embedded-sec-ssh-policy/`
- Specification: `specifications/ssh-policy.md`
- Files authored: 32 (Cargo.toml; src/{lib,algorithm,error,finding,ident,kexinit,namelist,negotiate,packet,policy,printable}.rs; tests/{assessment,classification,negotiation,parsing,properties}.rs + tests/common/mod.rs; examples/audit_offer.rs; fuzz/Cargo.toml + fuzz_targets/parse_stream.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/design.md, docs/validation.md)
- Tests authored: 18 unit tests in `src/`; 68 integration tests (17 parsing, 11 classification, 18 assessment, 16 negotiation, 6 proptest properties); 1 fuzz target
- Static review findings: see `reports/agent-40.md`
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent review, then coordinator commit; a later phase runs the commands in `docs/validation.md`
