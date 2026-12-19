# Task network-flow-summary

- Capability: network-flow-summary (P0)
- Owner (agent id): agent-05
- Decision: CREATE (core flow table) + WRAP (optional `etherparse` 0.21 bridge)
- Package path: `crates/embedded-sec-network-flow-summary/`
- Specification: `specifications/network-flow-summary.md`
- Files authored: 22 (Cargo.toml, src/{lib,error,key,record,table,top,bridge}.rs, tests/{flow_table,etherparse_bridge}.rs, examples/summarize.rs, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md, .gitignore)
- Tests authored: unit tests in every module; integration tests for directions/flags, IPv6, capacity N/N+1, idle reclaim, LRU eviction, expiry boundaries, remove/pop, top-K ordering/ties/K=0/K>N, saturation; proptest accounting-conservation invariant under both full-table policies and arbitrary timestamps; feature-gated etherparse bridge tests with hand-built Ethernet/IPv4/TCP, IPv6/UDP, ARP frames and all truncation prefixes.
- Static review findings: see `reports/agent-05.md`.
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator commit; later validation phase runs the commands in `docs/validation.md` (note MSRV 1.83 with `etherparse`).
