# Task ble-tracker-detect

- Capability: ble-tracker-detect (P2)
- Owner (agent id): agent-30
- Decision: CREATE
- Package path: crates/embedded-sec-ble-tracker-detect/
- Files authored: Cargo.toml; src/{lib,ad,rules,classify,fingerprint,follow,error}.rs; tests/{classify_formats,follow_rule,proptest_never_panics}.rs; examples/follow.rs; fuzz/Cargo.toml; fuzz/fuzz_targets/classify_and_follow.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim copies of repo root), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore (25 files); specifications/ble-tracker-detect.md; reports/agent-30.md
- Tests authored: 35 unit tests (AD walker, rules primitives, classification, FNV-1a known answers, keys, policy, detector) + 28 classification integration tests (synthetic fixture per documented format, separated vs near-owner, unknown-registered boundaries, negatives: iBeacon, Eddystone UID/TLM, company 0xFFFF) + 23 follow-rule integration tests (K−1/K, T−1/T, hold-off, rotation handling, salt independence, expiry, eviction, flood, time regression, N = 0/1) + 5 proptest properties + 2 doc tests + 1 fuzz target. None executed.
- Static review findings: see reports/agent-30.md (needless explicit lifetime on `Selector::body`; `?;` statement in `check_following` rewritten; mis-described framing fixture split into two correct tests).
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: validation phase (commands in docs/validation.md); confirm DULT network-ID registry and the Apple short-form length value (0x02); hardware test with own trackers only.
- Update (followup-04, 2026-12-23): test functions are now 36 unit and 64 integration (property tests included); FMDN 0x40 is `NotIndicated`. See reports/followup-04.md.
