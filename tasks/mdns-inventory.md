# Task mdns-inventory

- Capability: mdns-inventory (P1)
- Owner (agent id): agent-12
- Decision: CREATE (dependency-free bounded mDNS/DNS-SD reader + inventory + findings; independent of `embedded-sec-dns-observation`, duplication documented in `docs/design.md`)
- Package path: `crates/embedded-sec-mdns-inventory/`
- Specification: `specifications/mdns-inventory.md`
- Files authored: 26 (Cargo.toml, src/{lib,error,name,txt,message,finding,policy,inventory}.rs, tests/{common/mod,parse,inventory}.rs, examples/inventory.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/parse_and_observe.rs, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md, .gitignore)
- Tests authored: about 72 unit/integration tests (hand-encoded compressed messages with byte offsets, pointer self/forward/own-run/loop/16-vs-17 jumps, 255/256-octet names, every truncation prefix, RDATA length rules, TXT RFC 6763 rules, FNV-1a KAT, local-scope rules, PTR/SRV/TXT/A/AAAA inventory, TTL expiry boundaries, goodbye with/without grace, conflicting SRV, watchlist, capacity/reclaim, opcode/rcode, QU/cache-flush counts, redacted Debug) + 2 proptests + 1 fuzz target.
- Static review findings: see `reports/agent-12.md`.
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator commit; later validation per `docs/validation.md`; consider a shared DNS wire crate with agent-06.
