# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]`, `#![forbid(unsafe_code)]`, no allocation, no panics on input, bounded loops and recursion (`MAX_DEPTH_CAP`).
- Any change to the accepted Cargo.lock subset must update the module docs in `src/lock.rs`, the README and `../../specifications/dependency-manifest.md` together.
- Findings must not include source URLs or checksums.
- No network access from this crate; yanked/advisory data is caller-supplied.
