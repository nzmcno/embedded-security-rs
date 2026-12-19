# Task dependency-manifest

- Capability: dependency-manifest (P1)
- Owner (agent id): agent-22
- Decision: CREATE
- Package path: crates/embedded-sec-dependency-manifest
- Files authored: 24 package files (6 src modules, 2 test files, 1 example, 2 fuzz targets + fuzz Cargo.toml, standard docs/licenses) + specifications/dependency-manifest.md
- Tests authored: 27 #[test] — Cargo.lock subset (synthetic v4 lockfile, CRLF, ignored sections, 15 unsupported-syntax cases with line numbers, stanza errors, fusing, all limits, table capacity), SPDX Annex D (precedence, +, WITH, DocumentRef/LicenseRef, 19 error cases, slash mode, depth/token/capacity), evaluation lattice, every finding kind; proptest never-panic + AND/OR reference; fuzz targets cargo_lock and spdx_expression
- Static review findings: see reports/agent-22.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile and test; differential host test against `cargo metadata` package counts and the `spdx` crate; CycloneDX JSON scanner as follow-up task
