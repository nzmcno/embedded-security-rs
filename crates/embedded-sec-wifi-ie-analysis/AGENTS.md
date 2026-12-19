# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Keep the package dependency-free; any parser bridge goes behind an optional feature and must respect MSRV 1.81.
- Never print element bodies in `Debug`/`Display` (they may contain SSIDs). Findings carry IDs, lengths and offsets only.
- When adding named element IDs, cite the IEEE 802.11 clause and add round-trip, length-rule and ordering tests.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
