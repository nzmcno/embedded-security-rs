# Task firewall-ruleset-audit

- Capability: firewall-ruleset-audit (P2)
- Owner (agent id): agent-60
- Decision: CREATE (existing crates run iptables or nft, model the JSON of nft, or compare single rules with criteria; none evaluates an `iptables-save` text with order, chains and policies; see specifications/firewall-ruleset-audit.md)
- Package path: crates/embedded-sec-firewall-ruleset-audit/
- Files authored: Cargo.toml; src/{lib,condition,finding,forwarding,model,net,packet,ports,rule,settings,structure,survey,text,walk}.rs; tests/{exposure,ipv6,properties,redaction,syntax,typical}.rs, tests/common/mod.rs; examples/audit_ruleset.rs; fuzz/Cargo.toml, fuzz/fuzz_targets/audit_text.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim root copies), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/firewall-ruleset-audit.md; tasks/firewall-ruleset-audit.md; reports/agent-60.md
- Tests authored: 45 unit tests, 54 integration tests (4 of them property tests), 1 documentation example, 1 fuzz target; listed in the package's docs/validation.md
- Static review findings: see reports/agent-60.md; independent review: reports/reviewer-63.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: the validation commands and the comparison with a real system in docs/validation.md
