# Task sudoers-audit

- Capability: audit of the texts of sudoers files and of `doas.conf` for rules that give away more rights than they seem to
- Owner (agent id): agent-87
- Decision: CREATE (`specifications/sudoers-audit.md`)
- Package path: `crates/embedded-sec-sudoers-audit`
- Files authored: 41 in the package, plus the specification, this file and `reports/agent-87.md`
- Tests authored: 40 unit, 46 integration (4 of them property tests), 1 documentation test, 1 fuzz target. None was run
- Static review findings: by the author only; see `reports/agent-87.md`. An independent review is needed
- Validation: NOT_RUN
- Commit SHA: none (the coordinator commits)
- Next action: independent review of `src/programs.rs`, `src/rules.rs` and `src/include.rs`; then the comparison with `visudo`, `cvtsudoers` and `doas -C` in `docs/validation.md`
