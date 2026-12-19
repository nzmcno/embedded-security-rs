# Task file-signatures

- Capability: file-signatures (P1)
- Owner (agent id): agent-14
- Decision: CREATE (infer 0.22.0 evaluated; WRAP/EXTEND rejected)
- Package path: `crates/embedded-sec-file-signatures/`
- Files authored: Cargo.toml, src/{lib,error,rule,builtin,identify}.rs, tests/public_api.rs, examples/triage.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/identify.rs, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md, .gitignore (21 files); spec `specifications/file-signatures.md`.
- Tests authored: unit tests (pattern bounds/masks, rule/validator logic, PE/ELF/ESP/Intel HEX validators, tie-breaking, caller-only mode, inspection limit, validate_rules variants); integration tests (every built-in format from synthetic headers, PE→MZ fallback, UF2 end magic, ESP plausibility, near misses → Unknown, caller rules with masks); proptests (never panics + best-match consistency, bytes beyond limit ignored, known prefix + random tail); fuzz target `identify`.
- Static review findings: see `reports/agent-14.md`.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run `docs/validation.md` commands and the fuzz target; human review of libfuzzer-sys NCSA component (fuzz-only).
