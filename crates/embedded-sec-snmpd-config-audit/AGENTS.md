# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources: every new walk over the text goes through `Audit::walk`, which pays for it.
- Findings carry kinds, numbers and counts, never text from the input. `Word` has no `Debug` on purpose.
- Input that is not understood in a judged line must give a finding.
- When in doubt, report the access. New limits go into the README.
- Rules need a source in net-snmp with the version. Do not copy or translate code.
- No lists of guessable communities or passphrases beyond the two published names. No code that tries them.
- Advice in the README must not cost an owner the monitoring.
- Update `CHANGELOG.md`, the finding tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
