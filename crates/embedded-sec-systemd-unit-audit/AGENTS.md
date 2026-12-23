# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry no text from the files. Do not add the name of a unit, program, user or address to a finding.
- What cannot be judged is a finding, never silence. A specifier or variable is unknown, not harmless.
- **The rules for commands are shared with `embedded-sec-init-service-audit`.** `docs/design.md` lists the parts. Change both packages, and `tests/agreement.rs`.
- For every setting that is evaluated, the specification says what happens if it is given several times.
- Do not read or copy source code of systemd. Use its documentation, and name the version.
- Do not add a score. Do not add instructions for getting access to a device.
- Update `CHANGELOG.md`, `docs/design.md`, the tables in `README.md` and the specification with every change.
