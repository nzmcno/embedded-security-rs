# Task boot-log-posture

- Capability: boot-log-posture (P2) - heuristic extraction of security-relevant facts from supplied ESP32-S3 boot log lines, with boot stage, confidence and source citation
- Owner (agent id): agent-37
- Decision: CREATE (bootintel-detectors 0.13.0 is std + regex and covers SoC/version identification only; embedded-sec-log-normalize parses single lines without boot state)
- Package path: crates/embedded-sec-boot-log-posture/
- Files authored (30 in the crate): Cargo.toml; src/{lib,analyzer,clean,fact,finding,prefix,rules,scan,stage,text}.rs; tests/{common/mod,facts,stages,findings,robustness}.rs; examples/assess_log.rs; fuzz/{Cargo.toml,fuzz_targets/analyze_log.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE (copied from root), docs/{design,validation}.md, .gitignore; plus specifications/boot-log-posture.md and reports/agent-37.md
- Tests authored: see reports/agent-37.md; not run
- Static review findings: see reports/agent-37.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile and run at MSRV 1.81 and on thumbv7em/xtensa; settle the `waiting for download` assumption on a development board (docs/validation.md)
