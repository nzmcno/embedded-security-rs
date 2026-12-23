# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry codes, numbers and names from `src/tables.rs`, never text from the input. The types in `src/text.rs` get no `Debug`.
- What the crate cannot judge (unknown name or word, version, further file, repeated value) must give a finding, never silence.
- chrony, systemd and BusyBox are under the GPL or LGPL. Take facts from their documentation only. Do not open their source code, and copy no text. The tables stay in alphabetical order.
- State for each default the version for which it holds, and where this is documented.
- Weak protection never looks worse than none. NTS without a check of certificates and Autokey have findings of their own.
- Advice in the README has to work on a device without a battery-backed clock.
- Update `CHANGELOG.md`, the finding tables in `README.md` and `THIRD_PARTY_NOTICES.md` with every change.
