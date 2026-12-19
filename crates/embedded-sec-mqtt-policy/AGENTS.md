# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Never store, borrow into a returned value, print or log MQTT password bytes. Keep the user name length-only unless the caller opts in; keep `CapturedUsername` `Debug` redacted.
- Paraphrase the OASIS MQTT 3.1.1 / 5.0 standards and cite section numbers; do not copy standard text or code from other MQTT crates.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
