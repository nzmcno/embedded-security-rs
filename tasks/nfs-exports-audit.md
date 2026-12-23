# Task nfs-exports-audit

- Capability: nfs-exports-audit (P2)
- Owner (agent id): agent-96
- Decision: CREATE; no crate of the repository and no library on crates.io was found that judges `/etc/exports` or `nfs.conf` (see specifications/nfs-exports-audit.md)
- Package path: crates/embedded-sec-nfs-exports-audit/
- Files authored: Cargo.toml; src/{lib,audit,client,conf,exports,finding,input,item,options,path,text}.rs; tests/{format,properties,redaction,rules,settings,typical}.rs, tests/common/mod.rs; examples/audit_texts.rs; fuzz/Cargo.toml, fuzz/fuzz_targets/audit_files.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim root copies), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/nfs-exports-audit.md; reports/agent-96.md
- Tests authored: 46 unit tests, 52 integration tests (5 of them property tests), 1 doc test, 1 fuzz target; listed in the package's docs/validation.md
- Static review findings: see reports/agent-96.md; independent static review: reports/reviewer-95.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: the validation commands and the comparison with a real server in docs/validation.md
