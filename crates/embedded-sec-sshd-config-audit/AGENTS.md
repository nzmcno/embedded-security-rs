# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry codes, numbers and keywords, never text from the input. No type that leaves the crate may hold a user name, address, path or comment.
- "Unknown" is a result of its own. Never treat a missing keyword or an unreadable value as fine.
- Input that is not understood in a judged keyword must give a finding.
- Rules and defaults need a source in OpenSSH (release notes, manual page or source with the version). Do not copy code. Do not open ssh-audit.
- Advice in the README must not lock an owner out.
- Update `CHANGELOG.md`, the finding tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
