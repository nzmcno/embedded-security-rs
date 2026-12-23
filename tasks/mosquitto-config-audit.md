# Task mosquitto-config-audit

- Capability: mosquitto-config-audit (P2)
- Owner (agent id): agent-59
- Decision: CREATE (no crate found that audits `mosquitto.conf`; the closest, `mercurio-server`, reads ACL files in Mosquitto's format but needs `std`, stops at the first error and does not judge; see specifications/mosquitto-config-audit.md)
- Package path: crates/embedded-sec-mosquitto-config-audit/
- Files authored: Cargo.toml; src/{lib,acl,bridge,config,finding,listener,options,text}.rs; tests/{syntax,listeners,bridges,acl,typical,redaction,properties}.rs, tests/common/mod.rs; examples/audit.rs, examples/mosquitto.conf, examples/acl.txt; fuzz/Cargo.toml, fuzz/fuzz_targets/audit.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim root copies), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/mosquitto-config-audit.md; reports/agent-59.md
- Tests authored: 17 unit tests, 57 integration tests (4 of them property tests), 1 fuzz target; listed in the package's docs/validation.md
- Static review findings: see reports/agent-59.md; independent review: reports/reviewer-62.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: the validation commands and the comparison with the real broker in docs/validation.md
