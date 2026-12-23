# Task package-source-audit

- Capability: package-source-audit (P2)
- Owner (agent id): agent-94
- Decision: CREATE (`apt-sources` and `oma-apt-sources-lists` read sources of apt with `std` and do not judge; `reforge-lintian-apt` and `reforge-apt-signed-by` check single points and are GPL; nothing found for opkg or apk; see specifications/package-source-audit.md)
- Package path: crates/embedded-sec-package-source-audit/
- Files authored: Cargo.toml; src/{lib,address,apk,apt,command,finding,input,names,opkg,place,text}.rs, src/apt/{conf,entry,list,settings,stanza}.rs; tests/{apk,apt_conf,apt_sources,files,opkg,properties,redaction,typical}.rs, tests/common/mod.rs; examples/audit_sources.rs; fuzz/Cargo.toml, fuzz/fuzz_targets/audit_files.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim root copies), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/package-source-audit.md; reports/agent-94.md
- Tests authored: 28 unit tests, 54 integration tests (5 of them property tests), 1 doc test, 1 fuzz target; listed in the package's docs/validation.md
- Static review findings: see reports/agent-94.md; independent static review: reports/reviewer-93.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Licence review: DONE by the author (manuals, change logs and commit messages read as documentation; no source file of apt, opkg or apk-tools opened; lines seen by accident are named in THIRD_PARTY_NOTICES.md)
- Next action: the validation commands and the comparison with the package managers in docs/validation.md
