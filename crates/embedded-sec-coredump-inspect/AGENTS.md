# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Never add a function that returns captured memory, registers or stack pointers. Types that hold such data have no `Debug`, or one that prints lengths only.
- A dump that cannot be parsed must keep `may_disclose()` true. Only a completely erased partition is `NoDump`.
- "Valid" needs a checksum that was computed and compared. Without the `sha2` feature, SHA-256 is "not checked".
- Take format facts from ESP-IDF or esp-coredump (Apache-2.0) and cite release, file and line. Do not consult esptool (GPL).
- Finding codes are stable: add new ones, never rename. Keep `MAX_FINDINGS` above the bound in `docs/design.md`.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
