# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- The network key and the PSKc must never be stored in a type, returned, printed, hashed or compared with a caller-supplied value or with another dataset. Do not say which published example matched. Errors carry offsets and element names, never input bytes, lengths or types.
- Do not change the polarity of a security policy bit without citing the OpenThread source line. Four bits are inverted.
- `src/test_support.rs` is test-only. Keep it independent of the decoder and out of the public API.
- New published examples in `src/secret.rs` need file, line and version. Never add the key of a real network.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
