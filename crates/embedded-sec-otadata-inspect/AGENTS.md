# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Read-only: no encoder, no public constructor from field values, no "set boot slot".
- Selection rules mirror the ESP-IDF bootloader, quirks included. Cite the source file and release when changing them.
- Finding codes are stable: add new ones, never rename. Keep `MAX_FINDINGS` above the per-assessment maximum documented in `docs/design.md`.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
