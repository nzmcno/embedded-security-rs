# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package-specific: the SNMP community string, USM user name and authentication/privacy parameters must never be stored, returned or printed; only lengths and the constant-time "known default" boolean. Engine IDs are identifiers: keep the redacting `Debug`.
- Never add sending, responding, credential guessing or SNMPv3 decryption features.
