# Task ble-ad-analysis

- Capability: ble-ad-analysis (P0)
- Owner (agent id): agent-03
- Decision: CREATE
- Package path: crates/embedded-sec-ble-ad-analysis/
- Files authored: Cargo.toml; src/{lib,ad_type,error,iter,data,beacon,analysis}.rs; tests/{public_api,proptest_never_panics}.rs; examples/analyze_payload.rs; fuzz/{Cargo.toml,fuzz_targets/ad_parser.rs}; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/ble-ad-analysis.md
- Tests authored: unit tests per module (AD type round trip, iterator edge cases, typed decode of every modelled type, beacon exact/near-miss, analysis findings and capacity), integration tests (end-to-end iBeacon/Eddystone, malformed inputs, 0/1/31/1649/1650/1651 boundaries), proptest never-panics + bounds, libFuzzer target `ad_parser`.
- Static review findings: see reports/agent-03.md.
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile and run tests/clippy/fuzz in the validation phase; decide on duplicate checks for other singleton AD types.
