# Task openwrt-config-audit

- Capability: openwrt-config-audit (P2)
- Owner (agent id): agent-64
- Decision: CREATE (existing crates read and write UCI files or talk to a running router, none judges them; `ucifer` is GPL-3.0-or-later; see specifications/openwrt-config-audit.md)
- Package path: crates/embedded-sec-openwrt-config-audit/
- Files authored: Cargo.toml; src/{lib,dhcp,document,dropbear,file,finding,firewall,policy,ports,reader,rpcd,text,uhttpd,wireless}.rs; tests/{syntax,wireless,firewall,services,redaction,properties}.rs, tests/common/mod.rs; examples/audit_firewall.rs; fuzz/Cargo.toml, fuzz/fuzz_targets/audit.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim root copies), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/openwrt-config-audit.md; reports/agent-64.md
- Tests authored: 35 unit tests, 49 integration tests (5 of them property tests), 1 documentation test, 1 fuzz target; listed in the package's docs/validation.md
- Static review findings: see reports/agent-64.md; no independent review yet
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent review; then the validation commands and the comparison with a real router in docs/validation.md
