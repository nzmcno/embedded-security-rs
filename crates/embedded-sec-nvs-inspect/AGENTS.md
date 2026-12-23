# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Never expose NVS item values: no public field, accessor, `Debug`, `Display` or finding may carry value bytes or value CRCs. Nothing derived from a CRC-failing entry may be exposed. Entries claimed by an inconsistent header must stay withheld (location and count only). The only decoded value is the namespace index of namespace-table entries.
- Sensitive-key rules must be verified from public ESP-IDF sources (cite them); report presence only.
- Fixtures are synthetic: no real credentials, SSIDs or device dumps.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
