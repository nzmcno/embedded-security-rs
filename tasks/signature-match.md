# Task signature-match

- Capability: signature-match (P1)
- Owner (agent id): agent-18
- Decision: CREATE
- Package path: crates/embedded-sec-signature-match/
- Files authored: 22 (Cargo.toml, src/{lib,error,pattern,rule,scanner}.rs, tests/matching.rs, examples/scan_markers.rs, fuzz/{Cargo.toml,fuzz_targets/hex_pattern.rs,fuzz_targets/chunked_scan.rs}, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, licenses, THIRD_PARTY_NOTICES, docs/{design,validation}.md, .gitignore); spec at specifications/signature-match.md
- Tests authored: strict hex parser (indices of every error), const parse, matches across every split point and 1-byte chunks, nibble wildcards, at/within boundaries incl. u64::MAX overflow, conditions, budget exhaustion (mid-chunk, exact, zero), validation errors, redacting Debug; proptests (chunked == one-shot == naive reference, budget == truncated input, parser shape, Display round trip); 2 fuzz targets
- Static review findings: see reports/agent-18.md
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run docs/validation.md commands; consider BMH fast path for wildcard-free patterns
