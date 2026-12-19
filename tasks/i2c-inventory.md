# Task i2c-inventory

- Capability: i2c-inventory (P1) — authorized peripheral inventory records and adapter contracts
- Owner (agent id): agent-21
- Decision: CREATE (records + policy-gated adapter); REUSE `embedded-hal` 1.0 (optional) and `embedded-hal-mock` 0.11 (dev)
- Package path: `crates/embedded-sec-i2c-inventory/`
- Files authored: 21 in the package (Cargo.toml; src/{lib,error,address,record,inventory,probe}.rs; tests/{mock_scan,properties}.rs; examples/allowlist_scan.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/{design,validation}.md) + `specifications/i2c-inventory.md`
- Tests authored: 19 unit tests; 13 mock-hardware tests (embedded-hal-mock, every mock `.done()`); 2 proptest properties + 1 integration test
- Static review findings: see `reports/agent-21.md` (`#[must_use]` on a Result-returning fn removed; intra-doc links to feature-gated items replaced by code spans; RAM estimate corrected to ≈48–56 B/slot)
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run `docs/validation.md` commands with `--features embedded-hal`; bench test on an owned board (zero-length-write support of the ESP32-S3 HAL is unverified); consider async adapter and partial report on `Error::Bus`.
