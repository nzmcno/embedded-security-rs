# Task ssdp-observation

- Capability: ssdp-observation (P1)
- Owner (agent id): agent-12
- Decision: CREATE (dependency-free bounded HTTPU parser + UDA 2.0 clause 1 validation + USN inventory)
- Package path: `crates/embedded-sec-ssdp-observation/`
- Specification: `specifications/ssdp-observation.md`
- Files authored: 22 (Cargo.toml, src/{lib,error,message,fields,validate,inventory}.rs, tests/ssdp.rs, examples/observe.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/parse_validate_observe.rs, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md, .gitignore)
- Tests authored: about 45 unit/integration tests (NOTIFY alive/byebye/update, M-SEARCH and 200 response fixtures, line/header/message limits, obs-fold, missing headers per type, MAN/MX boundaries, max-age policy bounds, LOCATION scheme/userinfo/port/IPv4 class/IPv6/hostname/length, USN syntax and NT/ST match, duplicates, BOOTID/CONFIGID ranges, inventory insert/refresh/reboot/byebye/update/expiry/capacity, redacted Debug) + 2 proptests + 1 fuzz target.
- Static review findings: see `reports/agent-12.md`.
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator commit; verify CONFIGID bound and UDA clause references against the UDA 2.0 text during validation.
