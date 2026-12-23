# Task dbus-policy-audit

- Capability: dbus-policy-audit (P2)
- Owner (agent id): agent-82
- Decision: CREATE, with a known overlap: `lamco-dbus-tools` audits the policy of a whole machine, but is a set of `std` programs without a usable library and does not list findings about the settings of the bus (see specifications/dbus-policy-audit.md). The coordinator confirmed CREATE on 2026-12-23: the only public functions of that library start its programs
- Package path: crates/embedded-sec-dbus-policy-audit/
- Files authored: Cargo.toml; src/{lib,address,audit,finding,input,item,rule,text,value,walk,xml}.rs; tests/{format,properties,redaction,rules,settings,typical}.rs, tests/common/mod.rs; examples/audit_texts.rs; fuzz/Cargo.toml, fuzz/fuzz_targets/audit_files.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim root copies), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/dbus-policy-audit.md; reports/agent-82.md
- Tests authored: 33 unit tests, 39 integration tests (5 of them property tests), 1 doc test, 1 fuzz target; listed in the package's docs/validation.md
- Static review findings: see reports/agent-82.md; no independent review yet
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent review; then the validation commands and the comparison with real buses in docs/validation.md
