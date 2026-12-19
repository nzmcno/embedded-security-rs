# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Scope is advertised-configuration analysis only. Never add key derivation, handshake/PMKID processing, password testing or any transmission.
- Never store PMKIDs, SSIDs or BSSIDs in parsed structures or findings.
- New suite selectors or classification rules must cite the IEEE 802.11 clause or Wi-Fi Alliance specification section (paraphrased) and come with hand-derived byte vectors in tests.
- Keep the package independent of `embedded-sec-wifi-ie-analysis`.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
