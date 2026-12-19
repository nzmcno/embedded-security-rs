# Task service-inventory

- Capability: service-inventory (P1) — record explicitly authorized service metadata
- Owner (agent id): agent-21
- Decision: CREATE (reuses `core::net::IpAddr`; optional `serde` Serialize)
- Package path: `crates/embedded-sec-service-inventory/`
- Files authored: 23 in the package (Cargo.toml; src/{lib,error,text,record,inventory,diff,export,serde_impl}.rs; tests/{public_api,properties}.rs; examples/record_and_export.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/{design,validation}.md) + `specifications/service-inventory.md`
- Tests authored: 36 unit tests across modules; 5 integration tests; 4 proptest properties (invariants, ASCII single-line export, escaping, self-diff)
- Static review findings: see `reports/agent-21.md` (diff peek/next borrow pattern restructured; const-fn field mutation replaced by struct update; RAM estimate corrected to ≈220–240 B/slot; redundant trait import removed)
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run the commands in `docs/validation.md`; add serde round-trip test with a serializer dev-dependency; decide on exporting product/version truncation flags.
