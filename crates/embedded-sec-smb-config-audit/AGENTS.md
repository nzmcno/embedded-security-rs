# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry codes, numbers and names of settings from `src/settings.rs`, never text from the input. `Text`, `Line`, `Setting` and `Values` get no `Debug`.
- What the crate cannot know (version, interface, included file, unknown name or value) must give a finding, never silence.
- Samba is under GPL-3.0, ksmbd-tools and the Linux kernel under GPL-2.0. Take facts from their documentation only. Do not open their source code or example configurations, and copy no text. The one exception so far, a review, is in `THIRD_PARTY_NOTICES.md`; rows marked "source code" in the README come from it.
- Samba and ksmbd read the same names in different ways. Say for each change which of the two it is about, and where this is documented.
- The tables in `src/settings.rs` are searched by halves. Keep them sorted by name without blanks.
- Commands: report that one runs and whether text of a client reaches it. Never describe how to exploit it.
- Update `CHANGELOG.md`, the finding tables in `README.md` and `THIRD_PARTY_NOTICES.md` with every change.
