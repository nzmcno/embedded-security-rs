# Task elf-hardening

- Capability: elf-hardening (P2) - read-only hardening analysis of a supplied ELF file
- Owner (agent id): agent-33 (continues the work of a stopped worker with the same id)
- Decision: CREATE (`rune-elf` 0.4.2 needs `alloc` and Rust 1.88 and checks stack-protector symbols in `.dynsym` only; `elf` 0.8.0 rejects files whose tables cannot be located; `object`/`goblin` have MSRV 1.85; the other tools are desktop CLIs)
- Package path: crates/embedded-sec-elf-hardening/
- Files authored (30 in the crate): Cargo.toml; src/{lib,error,ident,reader,header,segment,section,file,symbols,finding,analysis}.rs; tests/{common/mod,parse,findings,robustness}.rs; examples/inspect_elf.rs; fuzz/{Cargo.toml,fuzz_targets/analyze_elf.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE (identical to root), docs/{design,validation}.md, .gitignore; plus specifications/elf-hardening.md and reports/agent-33.md
- Tests authored: 34 unit + 42 integration + 5 proptest properties + 1 fuzz target. Byte-commented ELF32-LE Xtensa and ELF64-LE x86-64 fixtures; truncation at every length; extended numbering; every finding on and off; budgets and limits at their boundaries
- Static review findings: see reports/agent-33.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent static review, then compile and test at MSRV 1.81 and compare with `readelf -lSW` on own ESP-IDF builds (docs/validation.md)
