# Task wifi-mgmt-anomaly

- Capability: wifi-mgmt-anomaly (P2)
- Owner (agent id): agent-28
- Decision: CREATE (no runtime dependencies; in-house minimal receive-only management-frame parser because `ieee80211` 0.5.9 needs Rust 1.87 and ships frame builders; `radiochron` 0.6.0 is alloc-based and lacks thresholds/PMF/evil-twin/beacon checks)
- Package path: crates/embedded-sec-wifi-mgmt-anomaly/
- Files authored (34): Cargo.toml, .gitignore, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md, src/{lib,error,mac,reason,frame,body,policy,config,finding,stats,detector}.rs, tests/{common/mod,parse,flood,pmf,evil_twin,beacon_anomaly,tables,properties}.rs, examples/wids_replay.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/observe_frames.rs; plus specifications/wifi-mgmt-anomaly.md and reports/agent-28.md
- Tests authored: 49 unit tests across 10 modules (every header offset and truncation length, HT Control, FCS, subtypes incl. reserved, beacon fields/elements, RSN at every boundary, walk limit, redaction, ring window, LRU, suppression timing); 65 integration tests (parse, flood thresholds −1/=/+1, window rollover, reorder clamp, clock reset, 32-bit wrap, u64::MAX, PMF sources and MMIE cases, evil-twin cases, TSF tolerance boundary and interleaved spoofing, DS/interval/security changes, eviction/expiry/zero capacity, reason statistics, counters); 3 proptest properties; 1 fuzz target. None executed.
- Static review findings: see reports/agent-28.md
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run the commands in crates/embedded-sec-wifi-mgmt-anomaly/docs/validation.md (incl. `cargo +1.81 check` for const-fn builders in statics); measure detector size and DS-channel behaviour on ESP32-S3 in receive-only promiscuous mode.
