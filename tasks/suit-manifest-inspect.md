# Task suit-manifest-inspect

- Capability: suit-manifest-inspect (P2) - description of a supplied SUIT envelope (draft-ietf-suit-manifest-38) and findings about it; no signature verification, no execution
- Owner (agent id): agent-52
- Decision: CREATE. Closest crate: `dress-up` 0.1.1, a processor for devices; it does not list commands or defects and keeps those types private. `suit_validator` verifies, `taylor` writes, `brody` signs
- Package path: crates/embedded-sec-suit-manifest-inspect/
- Files authored (32 in the crate): Cargo.toml; src/{lib,error,cbor,names,sets,digest,auth,sequence,flow,envelope,finding,assess}.rs; tests/{common/mod,parse,assess,redaction,never_panics}.rs; examples/inspect_suit.rs; fuzz/{Cargo.toml,fuzz_targets/parse_and_assess.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE (identical to root), docs/{design,validation}.md, .gitignore; plus specifications/suit-manifest-inspect.md and reports/agent-52.md
- Tests authored: 34 unit + 53 integration + 5 proptest properties + 1 documentation test + 1 fuzz target. Hand-written 258-byte envelope; every truncation; every one of the 65 findings
- Static review findings: see reports/agent-52.md; independent review: reports/reviewer-57.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile and test at MSRV 1.81 with and without `sha2`, and parse the draft's examples locally (docs/validation.md)
