# Task systemd-unit-audit

- Capability: systemd-unit-audit (P2)
- Owner (agent id): agent-69
- Decision: CREATE (parsers such as `systemd-unit-edit` judge nothing, `systemd-lsp` and `systemd-linter` check validity, `pledgeshield` audits the running PC, `systemd-analyze security` rates restrictions only; see specifications/systemd-unit-audit.md)
- Package path: crates/embedded-sec-systemd-unit-audit/
- Files authored: Cargo.toml; src/{lib,audit,command,exec,finding,input,listen,program,protection,secret,syntax,wrapper}.rs; tests/{agreement,commands,files,protections,robustness,sockets,wrappers}.rs, tests/common/mod.rs; examples/audit_unit.rs; fuzz/Cargo.toml, fuzz/fuzz_targets/units.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim root copies), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/systemd-unit-audit.md; reports/agent-69.md
- Tests authored: 133 test functions, 3 of them property tests, and one documentation test; listed in the package's docs/validation.md
- Static review findings: see reports/agent-69.md; independent review: reports/reviewer-70.md; programs that start others: reports/agent-76.md (independent review of that part: reports/reviewer-76.md)
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: the validation commands in docs/validation.md
