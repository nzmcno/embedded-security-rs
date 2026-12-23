# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package-specific: never claim SP 800-90B validation or compliance. Every public getter must keep a failed or starting source from looking operational. Derive or cite every cutoff, and keep the rounding direction in `src/upward.rs`. Do not add a conditioner, a DRBG or an entropy estimator.
