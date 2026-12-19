# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded loops. Fixed-point arithmetic only (no floats) and `i128` for intermediate sums.
- Receive-only / supplied-data analysis: never add code that sends NTP requests, answers mode 6/7 queries, or builds monlist or control requests.
- MACs and extension fields are classified by length only. Any future verification must use RustCrypto crates, never hand-written primitives.
- Keep `Debug` of trailers and extension field values redacted.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
