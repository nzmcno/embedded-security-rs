# Task coredump-inspect

- Capability: coredump-inspect (P2) - presence, integrity, structure and disclosure of a supplied ESP-IDF core dump image, without exposing memory
- Owner (agent id): agent-43
- Decision: CREATE (no crate for ESP-IDF core dumps found; generic ELF crates lack the container, notes and findings, or need a newer Rust)
- Package path: crates/embedded-sec-coredump-inspect/
- Files authored: Cargo.toml; src/{lib,bytes,chip,context,crc,elf,error,finding,header,image,inspect,integrity,memory,note,panic_reason,segment}.rs; tests/{common/mod,versions,presence,structure,notes,robustness}.rs; examples/inspect_coredump.rs; fuzz/{Cargo.toml,fuzz_targets/inspect_coredump.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/{design,validation}.md, .gitignore; plus specifications/coredump-inspect.md and reports/agent-43.md
- Tests authored: see crates/embedded-sec-coredump-inspect/docs/validation.md
- Static review findings: see reports/agent-43.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent static review, then compile and test at MSRV 1.81 with and without the `sha2` feature
