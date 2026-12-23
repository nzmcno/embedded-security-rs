# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry codes, numbers and names of settings from `src/names.rs`, never text from the input. Types that hold input get no `Debug`.
- What the crate cannot know (version, build, firewall, a rule that cannot be read, a limit that was reached) must never count as a protection.
- Compare rules only through `src/compare.rs`. Never treat a mask as a prefix; it may have holes.
- The reader has to do what the program does, also where that is strange. Say for each change in which versions this is so.
- miniupnpd is under BSD-3-Clause. Take facts, copy nothing. Do not open files with another license in its header, nor the start script of OpenWrt (GPL-2.0).
- Defensive only: say how to close something, never how somebody could use an open service.
- Advice that can break programs needs a warning in the README.
- Update `CHANGELOG.md`, the finding tables in `README.md` and `THIRD_PARTY_NOTICES.md` with every change.
