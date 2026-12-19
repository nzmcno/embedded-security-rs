# Task protocol-identify

- Capability: protocol-identify (P1) — identify supported protocols from supplied data without guessing unknowns
- Owner (agent id): agent-20
- Decision: CREATE (existing crates are std-based, narrower or different in purpose; nDPI is LGPL C; see `specifications/protocol-identify.md`)
- Package path: `crates/embedded-sec-protocol-identify/`
- Files authored: 21 in the package (Cargo.toml, src/{lib,types,matchers,identify}.rs, tests/{identify,properties}.rs, examples/classify.rs, fuzz/{Cargo.toml,fuzz_targets/identify.rs}, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/{design,validation}.md, .gitignore) + `specifications/protocol-identify.md`
- Tests authored: one commented synthetic vector per protocol (15) with uniqueness reasoning, per-protocol negative mutations, wrong transport, Low-coincidence ranking, port-only → Unknown, zeros/0xFF (0..=300 bytes)/ASCII prose → Unknown, disabled matchers, port-hint consistency; unit tests for helpers/boundaries; proptest invariants (no panic, ranking, evidence bounds, identify/check agreement, port hint does not change the candidate set); fuzz target
- Static review findings: see `reports/agent-20.md`
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run the commands in `docs/validation.md`; calibrate confidences on a synthetic/licensed corpus
