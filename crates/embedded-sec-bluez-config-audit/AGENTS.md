# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry kinds, numbers and names of known keys, never text from the input. `SIRK` can be a secret.
- A judged setting without effect must give a finding, and the default must be judged instead.
- A default belongs to a release. Check a change in the published `*.conf` files of the tags, not from memory.
- BlueZ is GPL and LGPL, GLib is LGPL: use facts, copy no code or text, and do not follow the order of steps in the source. Write down which file you read.
- A new BlueZ release needs: keys and sections in `src/key.rs`, defaults in `src/judge.rs`, changed ways of reading in `src/value.rs` and `WAYS`, `NEWEST` in `src/version.rs`, and the documents that name 5.88.
- Do not write that an empty result means that nobody can pair. Do not describe attacks.
- Update `CHANGELOG.md`, the finding tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
