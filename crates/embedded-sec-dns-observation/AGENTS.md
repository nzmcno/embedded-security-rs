# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Keep the compression-pointer rule (target strictly below the current label-run start) intact; it is what guarantees termination.
- New record types: add a `RecordType` variant, a typed `RData` arm with exact-length validation, unit tests for short/long rdata.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
