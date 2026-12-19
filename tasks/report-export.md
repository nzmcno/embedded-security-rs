# Task report-export

- Capability: report-export (P2)
- Owner (agent id): agent-23
- Decision: CREATE `embedded-sec-report-export` (validated streaming JSON writer, minimal CBOR encoder, text table; zero runtime dependencies). minicbor not wrapped: BlueOak-1.0.0 license needs review and a subset suffices.
- Package path: `crates/embedded-sec-report-export/`
- Files authored: Cargo.toml, src/{lib,error,scalar,sink,json,cbor,text}.rs, tests/{json,cbor_rfc8949,text,properties}.rs, examples/finding_report.rs, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md, .gitignore; `specifications/report-export.md`
- Tests authored: RFC 8949 Appendix A known answers; RFC 8259 escaping; every JSON misuse error with nothing written; depth limits; sink poisoning at every buffer length; CBOR atomicity at every buffer length; table layout/truncation/sanitising; proptest (serde_json round trip, random call sequences, minimal CBOR heads).
- Static review findings: see `reports/agent-23.md`.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: compile/test; measure code size of `core::fmt` integer formatting on ESP32-S3.
