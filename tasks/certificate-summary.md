# Task certificate-summary

- Capability: certificate-summary (P0): bounded X.509 metadata extraction into a fixed-size summary; SHA-256 fingerprint; no signature verification
- Owner (agent id): agent-07
- Decision: CREATE (in-crate bounded DER walker; `sha2` 0.10.9 optional for fingerprints)
- Package path: `crates/embedded-sec-certificate-summary/`
- Specification: `specifications/certificate-summary.md`
- Files authored: 26 (Cargo.toml; src/{lib,error,der,bounded,oid,time,summary,parse}.rs; tests/{common/mod,parse,never_panics}.rs; examples/summarize.rs; fuzz/Cargo.toml + fuzz_targets/parse_certificate.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/design.md, docs/validation.md)
- Tests authored: about 31 unit tests (DER length/tag rules, integers, booleans, bit strings, time known-answers, OID classification, bounded copy, extension decoders); 24 integration tests using a synthetic DER builder (v1/v3, RSA/EC/Ed25519 keys, SAN/BC/KU/EKU, truncation, trailing data, duplicate extension, limits, fingerprint); proptest never-panics; 1 fuzz target
- Static review findings: see `reports/agent-07.md`
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator review and commit; later phase runs the `docs/validation.md` commands; check the OID encodings against the RFC 5280 / RFC 5480 / RFC 8410 text; consider an optional `x509-cert` bridge once its MSRV fits
