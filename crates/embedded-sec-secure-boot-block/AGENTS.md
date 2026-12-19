# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.

## Package notes

- Never add signing, key generation, eFuse writing or any bypass logic.
- Never describe a parsed block as "verified" or "signed" in docs, names or Display output.
- Keep the layout table in README, `block.rs` docs and the spec in sync with the cited Espressif sources.
