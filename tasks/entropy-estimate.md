# Task entropy-estimate

- Capability: entropy-estimate (P1)
- Owner (agent id): agent-14
- Decision: CREATE
- Package path: `crates/embedded-sec-entropy-estimate/`
- Files authored: Cargo.toml, src/{lib,error,bits,fixed,histogram,estimators,profile}.rs, tests/public_api.rs, examples/region_triage.rs, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md, .gitignore (21 files); spec `specifications/entropy-estimate.md`.
- Tests authored: unit tests per module (fixed-point log2/isqrt exactness and tolerance, EntropyBits conversions/Display, histogram streaming/ties/remove, exact Shannon/chi-square/MCV known answers with derivations, window counting, incremental-vs-scratch profile, truncation, thresholds, region merging); integration tests with a fully derivable synthetic image; proptests (never panics, H ≤ 8, MCV ≤ Shannon within tolerance, profile output bounds).
- Static review findings: see `reports/agent-14.md`.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run the commands in `docs/validation.md`; verify the SP 800-90B §6.3.1 paraphrase against the publication; measure stack/cycles on ESP32-S3.
