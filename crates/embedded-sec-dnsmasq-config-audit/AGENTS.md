# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry codes, numbers and option names from `src/options.rs`, never text from the input. `Word`, `Line`, `Setting` and `Pattern` get no `Debug`.
- What the crate cannot know (interface, version, included file, repeated value) must give a finding, never silence.
- dnsmasq is under the GPL. Take facts from its manual page and changelog only. Do not open its source code or its example configuration, and copy no text.
- State for each option you judge what repeating it does, and where this is documented (table in `README.md`).
- Two weaknesses with the same effect get the same severity. Keep the judgements in line with `embedded-sec-openwrt-config-audit`.
- Update `CHANGELOG.md`, the finding tables in `README.md` and `THIRD_PARTY_NOTICES.md` with every change.
