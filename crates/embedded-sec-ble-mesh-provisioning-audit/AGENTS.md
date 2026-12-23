# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Public Key, Confirmation, Random, Data and record contents never leave the package: no accessor, no `Debug`, no error field. The private `Held` buffers serve equality checks only.
- Never add a function that takes a candidate OOB value, or that calculates a confirmation, a key or an AuthValue. No sending and no PDU building.
- There is no verdict "secure". What a recording does not show is `Protection::Unknown` or a finding.
- Rules cite sections of Mesh Protocol v1.1 or of the Mesh Security Overview. Paraphrase; do not copy specification text.
- Fixtures are synthetic octets only: no real captures, keys or device UUIDs.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
