# Task account-file-audit

- Capability: account-file-audit (P2)
- Owner (agent id): agent-48
- Decision: CREATE (existing crates need `std`, query the running system or keep the hash in a public, printable field, and report no security findings; see specifications/account-file-audit.md)
- Package path: crates/embedded-sec-account-file-audit/
- Files authored: Cargo.toml; src/{lib,audit,finding,input,password,record}.rs; tests/{findings,robustness}.rs, tests/common/mod.rs; examples/audit_image.rs; fuzz/Cargo.toml, fuzz/fuzz_targets/account_files.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim root copies), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/account-file-audit.md; reports/agent-48.md
- Tests authored: 47 test functions, 4 of them property tests, and one documentation test; listed in the package's docs/validation.md
- Static review findings: see reports/agent-48.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent static review (above all missed spellings and the redaction claim), then the validation commands in docs/validation.md
