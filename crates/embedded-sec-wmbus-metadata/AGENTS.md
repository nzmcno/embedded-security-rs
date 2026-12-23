# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Never add radio access, sending, decryption, handling of meter keys, checks of authentication codes, or decoding of readings.
- What cannot be judged must become `Protection::Unknown` and a finding. Never a silent "fine".
- Do not read or copy GPL code (`wmbusmeters`, `rtl-wmbus`). Do not copy example telegrams from OMS Annex N.
- Mark facts that are not from a text you read yourself. The list is in `../../specifications/wmbus-metadata.md`.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
