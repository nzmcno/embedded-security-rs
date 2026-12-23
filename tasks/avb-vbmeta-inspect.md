# Task avb-vbmeta-inspect

- Capability: avb-vbmeta-inspect (P2) - inspection of Android Verified Boot (AVB 2.0) metadata: header, footer, descriptors
- Owner (agent id): agent-63
- Decision: CREATE (`android-doctor` 0.5.1 judges the same data, but is a host binary without a library; no library crate was found)
- Package path: crates/embedded-sec-avb-vbmeta-inspect/
- Files authored (35 in the crate): Cargo.toml; src/{lib,algorithm,assess,bytes,cmdline,coverage,descriptor,error,finding,footer,image,key,name,policy}.rs; tests/{common/mod,parse,assess,partitions,redaction,never_panics}.rs; examples/inspect_vbmeta.rs; fuzz/{Cargo.toml,fuzz_targets/parse_and_assess.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE (copied from the root), docs/{design,validation}.md, .gitignore; plus specifications/avb-vbmeta-inspect.md and reports/agent-63.md
- Tests authored: 21 unit + 55 integration + 7 proptest properties + 1 documentation test + 1 fuzz target. 81 of 82 finding codes occur in the integration tests; `AVB-TEST-KEY` needs a real test key and is part of the validation plan
- Static review findings: see reports/agent-63.md; independent review: reports/reviewer-65.md; later changes: reports/agent-74.md (independent review of the kernel arguments: reports/reviewer-77.md)
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile and test at MSRV 1.81 and compare with images made by avbtool (docs/validation.md)
