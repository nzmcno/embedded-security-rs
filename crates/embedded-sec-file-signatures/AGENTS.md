# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package-specific: every built-in rule must cite a public format specification in `docs/design.md` and `THIRD_PARTY_NOTICES.md`. Never import libmagic `magic` data or freedesktop shared-mime-info data. Prefer returning `Unknown` over adding weak rules; weak rules must be `Confidence::Low`.
