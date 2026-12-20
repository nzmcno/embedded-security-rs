# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Scope is anti-stalking detection for the person carrying the scanner. Do not add: advertisement construction/emission, tracker emulation, spoofing or cloning, GATT actions, cross-session identifiers, export of addresses/payloads/fragments, coordinates, or anything that locates or identifies a person or tracker owner.
- Every built-in rule must cite an open source in `specifications/ble-tracker-detect.md` with a confidence; never add a rule that guesses an undocumented layout or state. Mark self-chosen numbers as "our choice".
- `Debug` must not print payload bytes, fragments, addresses or bucket ids.
- Fixtures are synthetic (0xAA/0xBB/0xCC fills, locally administered style addresses).
