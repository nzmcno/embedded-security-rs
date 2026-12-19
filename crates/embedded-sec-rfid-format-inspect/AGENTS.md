# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package scope: interpretation of caller-supplied ISO/IEC 14443 Type A activation metadata. Hard exclusions: no cloning, UID emulation/spoofing helpers, key recovery, authentication, memory access, frame generation or attack descriptions. Reject contributions that add them.
- Family hints are heuristics; keep them labelled as such (`FindingKind::is_heuristic`).
- Specification: `../../specifications/rfid-format-inspect.md`.
