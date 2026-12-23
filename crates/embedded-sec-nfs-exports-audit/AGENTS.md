# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources, no recursion.
- **Do not open the source of nfs-utils, the Linux kernel, BusyBox (GPL-2.0) or nfs-ganesha (LGPL).** Manuals, change logs and RFCs are enough. Copy no text or example from them.
- No code that contacts a server or builds a message, and no explanation of how to leave a share or act as another user.
- Findings carry codes, numbers and names of known options and settings, never text from the input. That includes names of files.
- What is not documented gets a finding and the weaker reading. An option that protects counts only if it is understood, has no wrong value, and the stated version knows it. An unknown version never counts as new enough.
- A new option needs: an entry in `src/item.rs`, in `option`, and in `form` and `first_version` if it has a value or a version (`src/options.rs`), a judgement in `src/audit.rs` or a line under "Limitations", and tests.
- Networks are compared as integers. Keep the tests for other spellings of "everybody".
- Advice in the README must say what it can break.
- Update `CHANGELOG.md`, the finding tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
