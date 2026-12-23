# Task nvs-inspect

- Capability: nvs-inspect (P2) - read-only parser and auditor for supplied ESP-IDF NVS partition bytes; values never exposed
- Owner (agent id): agent-24
- Decision: CREATE (esp-nvs 0.6.3 is edition 2024 / alloc / `unsafe` / read-write driver that returns values; esp-nvs-partition-tool 0.2.3 is std with MSRV 1.87; ESP-IDF nvs_partition_tool is host Python and prints values)
- Package path: crates/embedded-sec-nvs-inspect/
- Files authored (32 in the crate): Cargo.toml; src/{lib,bytes,crc,error,key,page,item,partition,finding,assess,summary,key_partition}.rs; tests/{common/mod,parse,assess,summary,robustness}.rs; examples/inspect_nvs.rs; fuzz/{Cargo.toml,fuzz_targets/assess_partition.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE (copied from root), docs/{design,validation}.md, .gitignore; plus specifications/nvs-inspect.md and reports/agent-24.md
- Tests authored: 38 unit + 67 integration + 3 proptest properties + 1 fuzz target. CRC check value 0xCBF43926 and hand-derived NVS-variant values; hand-derived bitmap bytes (0xFA, 0xD2, 0xF3); exact finding lists for every finding variant and posture; truncation at every length 0..=8193; Debug/Display non-disclosure of synthetic secret markers; key redaction; key-partition posture
- Static review findings: see reports/agent-24.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile and run tests at MSRV 1.81 and on thumbv7em/xtensa; cross-check against `nvs_partition_gen.py` and `nvs_tool.py --integrity-check` on synthetic partitions (see docs/validation.md)
- Update (followup-05, 2026-12-23): test functions are now 41 unit and 82 integration (property tests included). Entries claimed by an inconsistent header are withheld. Still open: a value whose header is lost is scanned as possible headers (see README and reports/followup-05.md).
