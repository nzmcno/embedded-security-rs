# Task binary-regions

- Capability: binary-regions (P1)
- Owner (agent id): agent-18
- Decision: CREATE
- Package path: crates/embedded-sec-binary-regions/
- Files authored: 23 (Cargo.toml, src/{lib,error,label,region,validate,map,runs}.rs, tests/regions.rs, examples/validate_image.rs, fuzz/{Cargo.toml,fuzz_targets/regions.rs}, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES, docs/{design,validation}.md, .gitignore); spec at specifications/binary-regions.md
- Tests authored: unit tests in every module (u64 edges, overlap/adjacency, alignment, slicing, findings order, unsorted gap sweep, truncation, RegionMap boundaries, fill runs across chunks); integration + 3 proptests (chunking independence vs naive reference, gaps vs coverage bitmap, arbitrary u64 never panics); 1 fuzz target
- Static review findings: see reports/agent-18.md
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run docs/validation.md commands; measure RAM/stack on ESP32-S3
