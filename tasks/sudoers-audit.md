# Task sudoers-audit

- Capability: audit of the texts of sudoers files and of `doas.conf` for rules that give away more rights than they seem to
- Owner (agent id): agent-87
- Decision: CREATE (`specifications/sudoers-audit.md`)
- Package path: `crates/embedded-sec-sudoers-audit`
- Files authored: 41 in the package, plus the specification, this file and `reports/agent-87.md`
- Tests authored: 42 unit, 48 integration (4 of them property tests), 1 documentation test, 1 fuzz target. None was run
- Static review findings: `reports/agent-87.md` (author); independent static review: `reports/reviewer-89.md`
- Validation: NOT_RUN
- Commit SHA: see `registry/packages.json`
- Next action: the comparison with `visudo`, `cvtsudoers` and `doas -C` in `docs/validation.md`
