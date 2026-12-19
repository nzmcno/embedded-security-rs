# Task evidence-manifest

- Capability: evidence-manifest (P1)
- Owner (agent id): agent-18
- Decision: CREATE
- Package path: crates/embedded-sec-evidence-manifest/
- Files authored: 25 (Cargo.toml, src/{lib,error,text,time,model,json,sumfile,writer,self_digest}.rs, tests/manifest.rs, examples/build_manifest.rs, fuzz/{Cargo.toml,fuzz_targets/sha256sum_lines.rs}, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, licenses, THIRD_PARTY_NOTICES, docs/{design,validation}.md, .gitignore); spec at specifications/evidence-manifest.md
- Tests authored: RFC 3339 known answers (hand-derived, cross-checked with `date -u -r`), id/file-name policy, exact canonical JSON string, RFC 8785 escapes, buffer-too-small at every length, sha256sum write/parse round trip and 13 rejection cases, constant-time verify, redacting Debug, self-digest == SHA-256(JSON) [sha2]; proptests (round trip, parser never panics, printable sources); fuzz target
- Static review findings: see reports/agent-18.md
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run docs/validation.md commands; `sha256sum -c` interop spot check
