# Task artifact-digest

- Capability: artifact-digest (P0) - streaming evidence hashing with established crypto crates
- Owner (agent id): agent-09
- Decision: WRAP (sha2 0.10.9 / subtle 2.5 / optional sha1 0.10.6; no general no_std evidence-hashing crate found)
- Package path: crates/embedded-sec-artifact-digest/
- Files authored: Cargo.toml; src/{lib,error,value,hasher,manifest}.rs; tests/{known_answers,manifest,properties}.rs; examples/hash_artifacts.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, licenses, docs/{design,validation}.md, .gitignore; specifications/artifact-digest.md
- Tests authored: ~26 (unit + integration + proptest); NIST CSRC KATs for SHA-256 "", "abc", two-block message; SHA-512/SHA-1 "abc" (feature-gated); limits, hex, manifest outcomes
- Static review findings: see reports/agent-09.md (fixed: array literal element coercion in KAT test, subtle copyright text)
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile/test; decide ownership of Manifest vs P1 evidence-manifest
