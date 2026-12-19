# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package specifics:
  - Channel tables in `src/channel.rs` are paraphrased from the IEEE 802.11 channel plans; cite the clause if you change them and update the acceptance tests.
  - The overlap model in `src/overlap.rs` is a documented heuristic. Do not present it as a spectral measurement.
  - Keep statistics integer-only (no `libm`). Any new arithmetic must be checked or saturating and justified with a bound in a comment.
  - Entries must stay sorted by `Channel`; `search`/`insert_at` rely on it.
