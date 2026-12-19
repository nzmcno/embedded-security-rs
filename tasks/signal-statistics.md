# Task signal-statistics

- Capability: signal-statistics (P1)
- Owner (agent id): agent-14
- Decision: CREATE
- Package path: `crates/embedded-sec-signal-statistics/`
- Files authored: Cargo.toml, src/{lib,error,sample,math,ring,running,crossings,moving,histogram,percentile}.rs, tests/public_api.rs, examples/rssi_summary.rs, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md, .gitignore (24 files); spec `specifications/signal-statistics.md`.
- Tests authored: unit tests per module (textbook data set mean/variance/std/RMS with derivations, rounding toward −∞, full-scale u32/i32, crossings with on-level samples, hysteresis sequences and chatter, SMA/EMA known values, zero-capacity windows, histogram bins and validation, nearest-rank percentiles with eviction and duplicates); integration tests (RSSI session, jitter from caller timestamps, ADC histogram); proptests (bounds of mean/SMA/EMA/percentiles, hysteresis alternation).
- Static review findings: see `reports/agent-14.md`.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run `docs/validation.md` commands; measure i128 cost on Xtensa; decide on P² sketch later.
