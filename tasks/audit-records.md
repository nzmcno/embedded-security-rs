# Task audit-records

- Capability: audit-records (P0)
- Owner (agent id): agent-08
- Decision: CREATE
- Package path: crates/embedded-sec-audit-records/
- Files authored: 23 in the package (Cargo.toml, src/{lib,error,record,binary,log,json,chain}.rs, tests/formats.rs, examples/audit_trail.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/decode.rs, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES, docs/design.md, docs/validation.md, .gitignore) + specifications/audit-records.md
- Tests authored: hand-derived 24-byte frame, max-size frame, round trips for every value tag, buffer-too-small at every length, truncation at every offset, every strictness rule, ring overwrite/reject/N=0/N=1/sequence exhaustion/wraparound, JSON exact line + redaction, hash chain (FIPS 180-2 "abc" sanity, tamper, reorder, gap, eviction anchor, resume), proptest decode-never-panics / canonical re-encode / arbitrary record round trip, fuzz target.
- Static review findings: see reports/agent-08.md
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run docs/validation.md commands incl. `--features hash-chain`; verify hmac 0.12 API and add `keyed-chain`.
