# Task partition-inspect

- Capability: partition-inspect (P0) - validate supplied ESP partition table bytes
- Owner (agent id): agent-09
- Decision: CREATE (esp-idf-part is std; esp-partition-table no_std but rejects types 0x02/0x03 and unknown subtypes, no table-level analysis)
- Package path: crates/embedded-sec-partition-inspect/
- Files authored: Cargo.toml; src/{lib,error,types,entry,table,finding,inspect}.rs; tests/{common/mod,parse,inspect,robustness}.rs; examples/inspect_table.rs; fuzz/{Cargo.toml,fuzz_targets/parse_table.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, licenses, docs/{design,validation}.md, .gitignore; specifications/partition-inspect.md
- Tests authored: ~47 (unit + integration + proptest), documented IDF layouts clean, every finding variant, structural errors, 95-entry boundary, MD5 computed at test time with md-5 (never hard-coded), fuzz target
- Static review findings: see reports/agent-09.md (fixed: const pattern import for ENTRY_MAGIC, malformed alignment test rewritten)
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile/test; cross-check against gen_esp32part.py on IDF sample CSVs
