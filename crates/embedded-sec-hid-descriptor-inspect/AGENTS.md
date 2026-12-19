# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Scope: read-only interpretation of caller-supplied report descriptor bytes. Do not add report-data injection, descriptor generation for spoofing, or device emulation.
- New checks must cite the HID 1.11 section they paraphrase and come with a malformed-input test. Keep fixtures synthetic or cite the public spec example they transcribe.
