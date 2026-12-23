# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry codes, numbers and option names from `src/options.rs`, never text from the input. No type that outlives the reading of a line may hold a part of the input.
- What the crate cannot know (version, plugin, other files) must give a finding, never silence.
- Read every value the way the broker does. If versions differ, add the difference to the specification and the README.
- Mosquitto's source may be read for facts. Record the version. Copy no code and no documentation text.
- Two weaknesses with the same effect get the same severity.
- Update `CHANGELOG.md`, the finding tables in `README.md` and in the specification, and `THIRD_PARTY_NOTICES.md` with every change.
