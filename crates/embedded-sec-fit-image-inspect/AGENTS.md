# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input, no recursion, no allocation.
- Never write or imply that a signature is valid. This crate does not verify.
- Look nodes and properties up as libfdt does (first match, unit address rule). If a reader could see something else, there must be a finding.
- Every check that is not linear in the input pays with `Inspector::pay` before it runs. A refusal is `FITI-009`, never silence.
- Finding codes `FITI-001`..`FITI-061` are stable: add new ones at the end of the table in `src/finding.rs`, never reuse or renumber. Update README and specification with them.
- U-Boot is GPL-2.0+, and so are the chapter files of the FIT specification: take facts, no code, comments or text. Record what you read in `THIRD_PARTY_NOTICES.md`.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
