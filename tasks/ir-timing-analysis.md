# Task ir-timing-analysis

- Capability: ir-timing-analysis (P1) — analyze supplied IR pulse durations
- Owner (agent id): agent-17
- Decision: CREATE (diagnostics layer + independent NEC/RC-5/SIRC decoders from public SB-Projects timing descriptions; `infrared` 0.14.2 reviewed, not used)
- Package path: crates/embedded-sec-ir-timing-analysis/
- Files authored: 32 in the package (Cargo.toml, src/{lib,error,pulse,tolerance,stats,cluster,frames,fit,analysis}.rs, src/protocol/{mod,nec,rc5,sirc}.rs, tests/{protocols,analysis,properties}.rs, tests/common/mod.rs, examples/analyze_capture.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/analyze_train.rs, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md, .gitignore) + specifications/ir-timing-analysis.md
- Tests authored: unit tests in every module; integration tests with SB-Projects example values (NEC 0x59/0x16, RC-5 5/0x35, SIRC 1/19) as hand-derived literal layouts, jitter, error indices, NEC integrity cap, extended NEC, glitch merge, whole-capture segmentation; proptest never-panic + round trips under ±15 % jitter; one fuzz target
- Static review findings: see reports/agent-17.md
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: compile and run `docs/validation.md` commands; calibrate default tolerance/glitch threshold on real receiver captures (not committed)
