# Task ndef-inspect

- Capability: ndef-inspect (P1)
- Owner (agent id): agent-16
- Decision: CREATE (PORTABLE_NO_STD; acquisition needs EXTERNAL_HARDWARE NFC reader)
- Package path: `crates/embedded-sec-ndef-inspect/`
- Files authored: Cargo.toml, src/{lib,error,record,message,rtd,tlv,uri,policy}.rs, tests/{assess,robustness}.rs, examples/inspect_type2_area.rs, fuzz/{Cargo.toml,fuzz_targets/assess_message.rs,fuzz_targets/type2_tlv.rs}, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md, .gitignore (26 files); spec `specifications/ndef-inspect.md`.
- Tests authored: unit tests in every module (framing, truncation at every prefix, payload-limit boundaries, MB/ME/TNF/chunk rules, record-limit max/max+1, Text UTF-8/UTF-16, URI prefix 0x23/0x24, Smart Poster, TLV forms, URI facts, finding sink); integration tests for every finding family and Type 2 area → findings; proptest never-panic/bounds/round-trip; 2 fuzz targets.
- Static review findings: see `reports/agent-16.md` (fixed: PayloadTooLarge carries offset; test helper rewritten to avoid tuple-coercion reliance; `is_some_and` instead of `map_or(false, ..)`).
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run commands in `docs/validation.md`; verify RTD details (empty language code, URI table) against licensed NFC Forum texts; consider chunk reassembly into caller buffer and Handover Select walking.
