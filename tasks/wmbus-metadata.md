# Task wmbus-metadata

- Capability: wmbus-metadata (P2) - how well is a supplied Wireless M-Bus telegram protected, from its headers and without a key
- Owner (agent id): agent-55
- Decision: CREATE (`mbus-kit` 0.5.0 decodes the same layers, but does not judge them, keeps no state and does not redact; it needs Rust 1.85)
- Package path: crates/embedded-sec-wmbus-metadata/
- Files authored: Cargo.toml; src/{lib,address,afl,ell,error,finding,framing,link,pseudonym,report,tpl,tracker}.rs; tests/{common/mod,frames,over_time,pseudonymize,never_panics}.rs; examples/check_meter.rs; fuzz/{Cargo.toml,fuzz_targets/analyze.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/{design,validation}.md, .gitignore; plus specifications/wmbus-metadata.md and reports/agent-55.md
- Tests authored: see crates/embedded-sec-wmbus-metadata/docs/validation.md
- Static review findings: see reports/agent-55.md; independent review: reports/reviewer-56.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile and test at MSRV 1.81 with and without `pseudonymize`; compare with OMS Annex N by hand
