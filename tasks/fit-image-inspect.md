# Task fit-image-inspect

- Capability: fit-image-inspect (P2) - inspection of a supplied U-Boot FIT image and, optionally, the control device tree
- Owner (agent id): agent-51
- Decision: CREATE (no crate that reports on FIT signatures was found; `dtoolkit` 0.6.0, the best device tree parser, needs Rust 1.88 and rejects damaged trees as a whole)
- Package path: crates/embedded-sec-fit-image-inspect/
- Files authored (28 in the crate): Cargo.toml; src/{lib,error,text,tree,algorithm,fit,control,finding,inspect}.rs; tests/{common/mod,findings,api,robustness}.rs; examples/inspect_fit.rs; fuzz/{Cargo.toml,fuzz_targets/inspect_fit.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE (copied from the root), docs/{design,validation}.md, .gitignore; plus specifications/fit-image-inspect.md and reports/agent-51.md
- Tests authored: 23 unit + 52 integration + 4 proptest properties + 1 fuzz target. Every finding kind occurs in a test with the exact list of findings
- Static review findings: see reports/agent-51.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent static review, including a comparison with the GPL sources of U-Boot for similar structure; then compile and test at MSRV 1.81 and compare with `mkimage -l` and `fit_check_sign` (docs/validation.md)
