# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry codes, numbers and names of settings from `src/settings.rs`, never text from the input. `Text`, `Module`, `Setting`, `Rule` and `Summary` get no `Debug`.
- What the crate cannot know (version, included file, unknown name or value, secrets text) must give a finding, never silence. If a value is unclear, assume the weaker meaning.
- rsync is under GPL-3.0-or-later. Take facts from its manual pages, release notes and advisories only. Do not open its source code, and copy no sentence, table or example.
- `Version::fixes` holds the state of 2026-12-23. When it changes, change the date in the README and the specification too.
- Never describe how a weak module can be misused.
- Update `CHANGELOG.md`, the finding tables in `README.md` and in the specification, and `THIRD_PARTY_NOTICES.md` with every change.
