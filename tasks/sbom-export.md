# Task sbom-export

- Capability: sbom-export (P2)
- Owner (agent id): agent-38
- Decision: CREATE (allocation-free CycloneDX 1.6 JSON and SPDX 2.3 tag-value writers, no runtime dependencies)
- Package path: `crates/embedded-sec-sbom-export/`
- Specification: `specifications/sbom-export.md`
- Files authored: 29 (Cargo.toml, .gitignore, src/{lib,error,model,check,id,json,license,purl,cyclonedx,spdx}.rs, tests/{common/mod,cyclonedx,spdx,properties}.rs, examples/firmware_sbom.rs, fuzz/{Cargo.toml,fuzz_targets/write_sbom.rs}, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/{design,validation}.md)
- Tests authored: 25 unit, 23 integration, 5 proptest properties, 1 fuzz target; see `docs/validation.md` in the package.
- Static review findings: see `reports/agent-38.md`.
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent review, then the commands in `crates/embedded-sec-sbom-export/docs/validation.md`, including the two official validators.
