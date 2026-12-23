# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- This is not a password tool. Do not add: a password, candidate or word list as input, hashing, comparison of hashes (also not "these two accounts share a hash"), or any output of hashes, salts or cost parameters.
- Findings carry no text from the files, not even names. Do not add a name to a finding: in a damaged line it can be a hash.
- Cost thresholds stay constants. A configurable one would reveal the exact cost.
- Do not read or copy source code of glibc, BusyBox or shadow-utils. Use their manuals. musl, Dropbear and OpenSSH may be read.
- Test hashes are one repeated character of the right length. Never use a hash from a system, a document or a list.
- Update `CHANGELOG.md`, `docs/design.md`, the tables in `README.md` and the specification with every change.
