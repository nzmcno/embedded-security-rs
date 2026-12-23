# Task rsyncd-config-audit

- Capability: audit of the text of `rsyncd.conf` and of its secrets files for open modules, weak logins and protections that do nothing
- Owner (agent id): agent-97
- Decision: CREATE (`specifications/rsyncd-config-audit.md`)
- Package path: `crates/embedded-sec-rsyncd-config-audit`
- Files authored: 36 in the package, plus the specification, this file and `reports/agent-97.md`
- Tests authored: 44 unit, 49 integration (5 of them property tests), 1 documentation test, 1 fuzz target. None was run
- Static review findings: by the author, see `reports/agent-97.md`; independent static review: `reports/reviewer-96.md`
- Validation: NOT_RUN
- Commit SHA: none (the coordinator commits)
- Next action: the comparison with a real daemon in `docs/validation.md`, above all the points that the manual does not answer
