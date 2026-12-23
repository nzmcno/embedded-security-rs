# Task advisory-match

- Capability: advisory-match (P2)
- Owner (agent id): agent-32
- Decision: CREATE
- Package path: crates/embedded-sec-advisory-match/
- Files authored: 24 (Cargo.toml, .gitignore, src/{lib,error,record,semver,range,matcher}.rs, tests/{semver_precedence,osv_evaluation,matching}.rs, examples/match_inventory.rs, fuzz/{Cargo.toml,fuzz_targets/version_parse.rs}, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, licenses, THIRD_PARTY_NOTICES, docs/{design,validation}.md); spec at specifications/advisory-match.md
- Tests authored: all semver.org §11 orderings; the SemVer-evaluable OSV schema examples; versions equal to introduced, fixed, last_affected and limit; unsorted and same-version events; several ranges; malformed versions; every Indeterminate reason; withdrawn handling; budget, buffer and early-stop boundaries; proptests (precedence is a total order consistent with Eq and Hash and agrees with an independent model; evaluation agrees with a transcription of the schema algorithm; no panics); 1 fuzz target
- Static review findings: see reports/agent-32.md
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run the commands in docs/validation.md
