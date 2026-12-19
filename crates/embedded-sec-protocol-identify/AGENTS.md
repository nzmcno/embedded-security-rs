# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package-specific: never let a port number create or upgrade a match; every new matcher needs a cited, paraphrased rule, a documented confidence, a positive vector and negative/ambiguity tests. Do not copy rules from nDPI, Wireshark or other GPL/LGPL dissectors.
