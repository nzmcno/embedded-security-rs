# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Only an undecodable ELF header is an `Error`. Every later defect is a `Finding`.
- Finding codes `ELFH-001`..`ELFH-021` are stable: add new ones, never reuse or renumber. Every check raises its finding at most once; update `MAX_FINDINGS` when adding an emission site.
- Never claim absence ("missing", "absent", "outside") unless the whole relevant table was visited.
- Derive checks from the System V gABI and `elf(5)`. Do not consult or port checksec, binutils or pax-utils code.
- `Debug`/`Display` must not print file contents.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
