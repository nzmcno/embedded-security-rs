# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- No public type may hold payload bytes: no challenge, response, nonce, MIC, key or identity, not even shortened or hashed. Extend `tests/redaction.rs` with every new parser.
- No function that builds or sends a packet outside of tests.
- Every rating in `src/method.rs` cites a public source. Do not take code or tables from Wireshark, FreeRADIUS or other GPL tools.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
