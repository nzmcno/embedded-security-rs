# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- The passcode must stay unreadable. Do not add a getter, a comparison with a caller-supplied value, a public Base-38 decoder, `PartialEq`/`Hash` on payload types, or error data taken from the input.
- `src/test_support.rs` is test-only. Keep it independent of the decoder and out of the public API.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
