# Task ble-inventory

- Capability: ble-inventory (P0)
- Owner (agent id): agent-03
- Decision: CREATE
- Package path: crates/embedded-sec-ble-inventory/
- Files authored: Cargo.toml; src/{lib,address,error,inventory}.rs; tests/{public_api,proptest_never_panics}.rs; examples/observe.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/ble-inventory.md
- Tests authored: address byte order, sub-types for all top-bit patterns, random-part rule, HCI address type mapping; insert/dedup, RSSI (127 ignored), name truncation and precedence, eviction policies, expiry boundary, N = 0/1, clock regression, saturation, Debug redaction; proptest invariants across policies.
- Static review findings: see reports/agent-03.md.
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: validation phase; measure `size_of::<Option<Entry>>()` on Xtensa.
