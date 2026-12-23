# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.

## Package specifics

- Specification: `../../specifications/stp-observation.md`.
- Receive-only. Never add a function that builds or sends a BPDU, not even for the example or the fuzz target. Builders
  belong in `tests/common/` or in `#[cfg(test)]` modules.
- Do not open Wireshark, tcpdump, Linux bridge, mstpd or Yersinia sources. An attack tool is not a source.
- Input that cannot be judged gives a finding or a deviation, never nothing. A new finding that persists from BPDU to
  BPDU needs a `Topic`; update `MAX_FINDINGS_PER_FRAME` and its derivation in `docs/design.md`.
- Fixtures: locally administered addresses 02:00:00:00:xx:xx only, plus the standard group addresses.
