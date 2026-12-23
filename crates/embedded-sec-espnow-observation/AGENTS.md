# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.

## Package specifics

- Specification: `../../specifications/espnow-observation.md`. Keep its marks (documented, observed, IEEE, assumed) up to date when a fact is confirmed.
- Receive only. Never add code that builds or sends frames, decrypts, tries keys or returns body octets. Frame builders exist only in tests and the example.
- Never report a protected frame as certain ESP-NOW. Use `ProtectedGuess`.
- "Nothing found" and "not checked" must stay different results: `ListStatus::NotChecked`, `ProtectedGuess::CannotTell`, `LinkState::Undetermined`, `Observation::tracked`.
- Every heuristic finding belongs in `FindingKind::is_hint` and needs its harmless causes in the README.
- Test addresses are locally administered (`02:00:00:...`). No real captures.
