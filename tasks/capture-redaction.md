# Task capture-redaction

- Capability: capture-redaction (P0) — remove sensitive payloads and identifiers from exported records
- Owner (agent id): agent-04
- Decision: CREATE (no no_std in-place, policy-driven frame redaction crate found; see `specifications/capture-redaction.md`)
- Package path: `crates/embedded-sec-capture-redaction/`
- Files authored: Cargo.toml; src/{lib,policy,report,mask,checksum,pseudonym,walk,redactor}.rs; tests/{common/mod.rs,ethernet.rs,ieee80211.rs,properties.rs,pseudonymize.rs}; examples/redact_frame.rs; fuzz/{Cargo.toml,fuzz_targets/redact_frames.rs}; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, THIRD_PARTY_NOTICES.md, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/design.md, docs/validation.md
- Tests authored: unit tests (checksum known answer hand-derived, prefix bit math, MAC flag bits, keyed pseudonyms, fallback semantics, walk limits); integration tests over synthetic Ethernet/VLAN/ARP/IPv4/IPv6/TCP/UDP and 802.11/radiotap frames with byte-level comments, every-truncation sweeps; proptest never-panics/never-grows/idempotence; feature-gated pseudonymisation tests; 1 fuzz target
- Static review findings: see `reports/agent-04.md`
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: compile with and without `pseudonymize` at MSRV 1.81; run tests, proptest, fuzz; measure HMAC stack use on ESP32-S3
