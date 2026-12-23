# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry codes, numbers and names of known settings, never text from the input. No type that leaves the crate may hold an address, path, token, PIN or name. `Source` borrows the text; its `Debug` output shows only the length.
- A value that is judged and cannot be read must give a finding. Never treat it as fine.
- Judge a default only if both files are known and undamaged.
- Rules and defaults need a source in Mender (documentation or source with the version). Use facts, copy no code or text.
- An undisclosed weakness of Mender does not belong into this repository. Report it to the Mender project.
- A new version of Mender needs: settings and versions in `src/key.rs`, defaults, the constants of `Version`, and the documents that name 5.2.1 and 3.1.1.
- Advice in the README must not leave a device that accepts no update.
- Update `CHANGELOG.md`, the finding tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
