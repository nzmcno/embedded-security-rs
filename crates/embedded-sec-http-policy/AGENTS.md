# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package specifics: never store or print cookie values; findings carry ordinals only. Keep every tokenizer bounded by the `MAX_*` constants. The `httparse` bridge lives only in `src/raw.rs` behind the `httparse` feature; do not leak `httparse` types into the public API. No request sending or probing.
