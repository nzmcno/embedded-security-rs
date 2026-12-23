# Task ipsec-config-audit

Experimental. Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

- Capability: ipsec-config-audit (P2)
- Owner (agent id): agent-91
- Decision: CREATE (no library found that judges these files; `pq-doctor` 0.52.0 is a program that reads them for ML-KEM only; see specifications/ipsec-config-audit.md)
- Package path: crates/embedded-sec-ipsec-config-audit/
- Files authored: Cargo.toml; src/{lib,auth,finding,ipsec_conf,policy,proposal,reader,secret,secrets_file,strongswan,swanctl,syntax,table,text,totals,traffic}.rs; tests/{ipsec_conf,properties,redaction,strongswan,swanctl,syntax,typical}.rs, tests/common/mod.rs; examples/audit.rs, examples/swanctl.conf; fuzz/Cargo.toml, fuzz/fuzz_targets/audit.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim root copies), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/ipsec-config-audit.md; reports/agent-91.md
- Tests authored: 43 unit tests, 53 integration tests (5 of them property tests), 1 documentation example, 1 fuzz target; listed in the package's docs/validation.md
- Static review findings: see reports/agent-91.md; no independent review yet
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent static review, then the validation commands and the comparison with the real program in docs/validation.md
