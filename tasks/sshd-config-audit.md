# Task sshd-config-audit

- Capability: sshd-config-audit (P2)
- Owner (agent id): agent-58
- Decision: CREATE (the closest parser, `sshd-config`, needs `std` and does not judge; `sshdlint` and `verifconf` are tools; see specifications/sshd-config-audit.md)
- Package path: crates/embedded-sec-sshd-config-audit/
- Files authored: Cargo.toml; src/{lib,access,algorithm,finding,keyword,report,settings,text,value}.rs; tests/{syntax,access,server,matching,typical,redaction,properties}.rs, tests/common/mod.rs; examples/audit_config.rs; fuzz/Cargo.toml, fuzz/fuzz_targets/audit_text.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim root copies), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/sshd-config-audit.md; reports/agent-58.md
- Tests authored: 31 unit tests, 47 integration tests (4 of them property tests), 1 doc test, 1 fuzz target; listed in the package's docs/validation.md
- Static review findings: see reports/agent-58.md; independent review: reports/reviewer-64.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: the validation commands and the comparison with sshd in docs/validation.md
