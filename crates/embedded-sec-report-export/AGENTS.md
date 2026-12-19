# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.

## Package notes

- Misuse checks must stay *before* any write in `JsonWriter`; keep the poisoning rule.
- CBOR writes must stay atomic (bounds checked before copying).
- Do not add floats/tags/serde without updating `specifications/report-export.md`.
