# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package specifics: code-point tables (`src/cipher.rs`, `src/group.rs`, `src/sigscheme.rs`) must stay sorted (tests check) and must be re-checked against the IANA CSVs when edited; record the check date. Never add active probing; this crate only evaluates supplied observations. Keep `CertificateFacts` independent of `embedded-sec-certificate-summary` (mapping table in `src/facts.rs`).
