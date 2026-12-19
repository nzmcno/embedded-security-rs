# Task log-normalize

- Capability: log-normalize (P1)
- Owner (agent id): agent-22
- Decision: CREATE
- Package path: crates/embedded-sec-log-normalize
- Files authored: 30 package files (11 src modules, 2 test files, 1 example, 1 fuzz target + fuzz Cargo.toml, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md, .gitignore, Cargo.toml) + specifications/log-normalize.md
- Tests authored: 88 #[test] (unit + integration) — RFC 5424 incl. SD escapes and ABNF limits, RFC 3339 profile and days_from_civil known answers (hand-derived), RFC 3164 heuristic, ESP-IDF lines with ANSI SGR stripping, logfmt, detection/fallback, JSON Lines export escaping/redaction/truncation; proptest never-panic; fuzz target normalize_and_export
- Static review findings: see reports/agent-22.md (const-fn fixes, `*text` deref, ExportPolicy `..self` builders)
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: cargo test/clippy on host, build for thumbv7em and xtensa-esp32s3, run fuzz; cross-check RFC 5424 vectors against an independent parser (host-only)
