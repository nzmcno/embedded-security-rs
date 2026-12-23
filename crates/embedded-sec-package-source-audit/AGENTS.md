# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input, no recursion. Bounded resources, and a finding for each limit.
- Findings carry kinds and numbers, never text from the input or from file names.
- A line that is not understood must give a finding. An unclear value never counts as protection.
- apt, opkg and apk-tools are GPL: use manuals, change logs and commit messages for facts. Do not open their source, and copy no configuration files. Fixtures are synthetic, with reserved host names.
- Divide the header lines of keys in tests with `concat!`.
- New options: `OPTIONS` in `src/apt/entry.rs`, `SWITCHES` and `COUNT` in `src/apt/settings.rs`, `DECISIVE` and `OTHER` in `src/opkg.rs` and `src/apk.rs`.
- The list of writable places in `src/place.rs` agrees with `../embedded-sec-udev-rules-audit`. `/run/user` is a place of a user here.
- Do not write that an empty result means that packages are safe. Do not describe attacks.
- Update `CHANGELOG.md`, the tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
