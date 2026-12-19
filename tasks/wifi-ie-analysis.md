# Task wifi-ie-analysis

- Capability: wifi-ie-analysis (P0) — validate information elements using existing frame parsers
- Owner (agent id): agent-01
- Decision: CREATE (dependency-free validation layer; `ieee80211` 0.5.9 parses but has no validation findings and MSRV 1.87, so no bridge feature)
- Package path: crates/embedded-sec-wifi-ie-analysis/
- Files authored: Cargo.toml, src/{lib,element_id,elements,error,validate}.rs, tests/{validation,properties}.rs, examples/validate_region.rs, fuzz/{Cargo.toml,fuzz_targets/validate_ies.rs}, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/wifi-ie-analysis.md
- Tests authored: unit tests in every module (ID round trip for all 256 values, iterator boundaries incl. limit 0/max-1/max, truncation, extension/vendor accessors, redacting Debug, every finding kind and its disabling switch, report capacity N=0/N=2); integration tests with a synthetic 57-octet beacon cut at every offset; proptest (bounds, fused, counter consistency, well-formed regions complete); one fuzz target.
- Static review findings: see reports/agent-01.md (spec Error fields aligned with code; all input access via get/split_first/first_chunk; no unwrap/expect/indexing in library paths).
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator registry update; later phase runs docs/validation.md commands; verify element ID / extension ID values and Beacon order subset against IEEE 802.11-2020 text.
