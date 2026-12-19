# Task snmp-metadata

- Capability: snmp-metadata (P1) — read-only supplied SNMP message metadata parsing
- Owner (agent id): agent-20
- Decision: CREATE (no no_std zero-alloc SNMP parser that avoids retaining the community; see `specifications/snmp-metadata.md`)
- Package path: `crates/embedded-sec-snmp-metadata/`
- Files authored: 29 in the package (Cargo.toml, src/{lib,error,ber,oid,varbind,pdu,message,community,analysis,tally}.rs, tests/{common/mod,messages,findings,properties}.rs, examples/inspect.rs, fuzz/{Cargo.toml,fuzz_targets/parse_message.rs}, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/{design,validation}.md, .gitignore) + `specifications/snmp-metadata.md`
- Tests authored: unit tests in every module (BER lengths/integers/depth, OID known answers and limits, value kinds, PDU/error-status mappings, v3 flags, engine-ID formats, redacted Debug, constant-time matcher, findings capacity); integration tests with a hand-derived 40-byte v2c vector, v1 Set/Trap, v2c GetBulk/Response, v3 discovery/authPriv/non-USM/invalid flags, every truncation, limit boundaries; findings + tally distribution; proptest never-panic and INTEGER/unsigned/OID round trips; fuzz target
- Static review findings: see `reports/agent-20.md`
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run the commands in `docs/validation.md`; build for xtensa-esp32s3-none-elf; review severity calibration
