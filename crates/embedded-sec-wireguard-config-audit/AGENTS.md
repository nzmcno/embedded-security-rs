# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- A private or preshared key must never be stored in a type, returned, printed, hashed or compared with a caller-supplied value or with another key of the input. Do not say which published example matched.
- Findings carry codes, numbers and field names, never text from the input.
- Do not read the source of wireguard-tools or of the kernel module (GPL-2.0), and do not copy from it. If the manual pages leave a case open, add a finding, and say so in the README.
- Input that is not understood must give a finding.
- New published keys in `src/key.rs` need a source. Never add the key of a real network. Keys in tests are artificial words.
- Update `CHANGELOG.md`, the finding tables in `README.md` and in the specification, and `THIRD_PARTY_NOTICES.md` with every change.
