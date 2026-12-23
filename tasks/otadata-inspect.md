# Task otadata-inspect

- Capability: otadata-inspect (P2) - read-only inspection of a supplied ESP-IDF OTA data partition: entries, active slot, rollback posture
- Owner (agent id): agent-31 (continued from a worker that was stopped partway)
- Decision: CREATE (candidates are device-side updaters; `rustyfarian-esp-hal-network` 0.10.0 has a matching but private, chip-bound selection routine)
- Package path: crates/embedded-sec-otadata-inspect/
- Files authored: Cargo.toml; src/{lib,crc,error,state,entry,otadata,boot,layout,finding,assess}.rs; tests/{common/mod,parse,boot,assess,robustness}.rs; examples/inspect_otadata.rs; fuzz/{Cargo.toml,fuzz_targets/inspect_otadata.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/{design,validation}.md, .gitignore; plus specifications/otadata-inspect.md and reports/agent-31.md
- Tests authored: see crates/embedded-sec-otadata-inspect/docs/validation.md
- Static review findings: see reports/agent-31.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent static review, then compile and test at MSRV 1.81
