# Task firmware-verification-adapter

- Capability: firmware-verification-adapter (P2)
- Owner (agent id): agent-23
- Decision: CREATE `embedded-sec-secure-boot-block` (read-only, heap-free RSA Secure Boot v2 signature block/sector parser; no verification). Verification: REUSE/WRAP `espsign` 0.1.0 deferred; on-device ROM / `esp-hal::rsa` HARDWARE_REQUIRED.
- Package path: `crates/embedded-sec-secure-boot-block/`
- Files authored: Cargo.toml, src/{lib,block,sector,crc,error}.rs, tests/{parse,properties,key_digest}.rs, tests/common/mod.rs, examples/inspect_sector.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/parse_sector.rs, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md, .gitignore; `specifications/firmware-verification-adapter.md`
- Tests authored: CRC RevEng KAT + empty + single-bit; field offsets; length boundaries; check ordering; every CRC-range flip; reserved/padding reporting; sector slot classification and independence; proptest never-panic/corruption properties; sha2 key-digest tests; fuzz target.
- Static review findings: see `reports/agent-23.md`.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: validate against a real image signed with a throw-away test key (espsecure/espsign); consider an alloc-gated `espsign` verification adapter.
