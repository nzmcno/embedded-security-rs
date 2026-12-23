# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry codes, numbers and names of known keys, never text from the input. No type that leaves the crate may hold a path, slot name, signer name, address, PIN or comment.
- A key that is judged and cannot be read must give a finding. Never treat it as missing or as fine.
- Rules and defaults need a source in RAUC, GLib or OpenSSL (documentation or source with the version). RAUC and GLib are LGPL: use facts, copy no code or text.
- A new version of RAUC needs: keys and groups in `src/key.rs`, defaults, `RaucVersion::NEWEST_COMPARED`, messages and documents that name 1.15.2.
- Advice in the README must not leave a device that accepts no update.
- Update `CHANGELOG.md`, the finding tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
