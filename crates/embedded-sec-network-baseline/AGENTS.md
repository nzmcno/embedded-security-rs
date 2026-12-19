# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.

## Package specifics

- Specification: `../../specifications/network-baseline.md`.
- Zero dependencies. Passive only: never add probing, scanning or traffic generation.
- Deduplication is fail-open (a full dedup table may cause duplicate reports, never hidden ones); keep it that way.
- Invariant tested by proptest: `out.len() + out.dropped() == stats().reported` while the buffer is not cleared.
