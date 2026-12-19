# Task wifi-inventory

- Capability: wifi-inventory (P0)
- Owner (agent id): agent-02
- Decision: CREATE (REUSE RustCrypto hmac 0.12 + sha2 0.10 + zeroize <1.9 behind `pseudonymize`)
- Package path: crates/embedded-sec-wifi-inventory/
- Files authored: Cargo.toml, .gitignore, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md, src/{lib,bssid,error,export,inventory,pseudonym,ssid}.rs, tests/{api,properties,pseudonymize}.rs, examples/inventory_export.rs (23 files); specifications/wifi-inventory.md
- Tests authored: unit tests per module (BSSID bits/slices/redaction, SSID lengths 0/1/31/32/33, hidden detection, insert/update/out-of-order, eviction tie-break, stale-cannot-evict, N=0, expire boundaries, masks 0/8/12/48/49/200 bits, pseudonym determinism/domain separation/redaction); integration lifecycle and export privacy tests; feature-gated pseudonym tests; proptest random operation sequences for N=0/1/4 under both policies. No HMAC known-answer vector (cannot compute without execution). No fuzz target.
- Static review findings: see reports/agent-02.md
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run docs/validation.md commands incl. `cargo +1.81 check --features pseudonymize` and `cargo tree` to confirm the pinned crypto versions resolve; add an HMAC token KAT from that run.
