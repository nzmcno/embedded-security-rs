# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Never add decryption, MIC verification, key handling, transmission or injection. Analysis is receive-only metadata.
- Cite IEEE 802.15.4 / Zigbee 05-3474 sections and paraphrase; never copy specification text or code from GPL dissectors (Wireshark, KillerBee).
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
