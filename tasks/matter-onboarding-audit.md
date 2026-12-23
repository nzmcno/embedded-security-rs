# Task matter-onboarding-audit

- Capability: matter-onboarding-audit (P2)
- Owner (agent id): agent-35
- Decision: CREATE (existing parsers expose the passcode, exceed the 1.81 MSRV and report no findings; see specifications/matter-onboarding-audit.md)
- Package path: crates/embedded-sec-matter-onboarding-audit/
- Files authored: Cargo.toml; src/{lib,error,base38,verhoeff,passcode,qr,manual,audit,test_support}.rs; tests/{decoding,findings,redaction,properties}.rs; examples/audit_label.rs; fuzz/Cargo.toml, fuzz/fuzz_targets/qr_parser.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim root copies), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/matter-onboarding-audit.md; reports/agent-35.md
- Tests authored: listed in the package's docs/validation.md
- Static review findings: see reports/agent-35.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent static review, then the validation commands in docs/validation.md
