# Task mcuboot-inspect

- Capability: mcuboot-inspect (P2) - header, TLV areas, signature and encryption records, security counter and slot trailer of a supplied MCUboot image or slot, with findings
- Owner (agent id): agent-45
- Decision: CREATE (no checked crate reads the protected TLV area or the trailer in `no_std`, or gives findings)
- Package path: crates/embedded-sec-mcuboot-inspect/
- Files authored: Cargo.toml; src/{lib,bytes,context,error,finding,header,inspect,summary,tlv,trailer,view,walk}.rs; tests/{common/mod,image,trailer,robustness}.rs; examples/inspect_mcuboot.rs; fuzz/{Cargo.toml,fuzz_targets/inspect_mcuboot.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/{design,validation}.md, .gitignore; plus specifications/mcuboot-inspect.md and reports/agent-45.md
- Tests authored: 34 unit tests, 56 integration tests (4 of them property tests), 1 fuzz target; see crates/embedded-sec-mcuboot-inspect/docs/validation.md
- Static review findings: see reports/agent-45.md; independent review: reports/reviewer-49.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile and test at MSRV 1.81 and compare with imgtool v2.5.0
