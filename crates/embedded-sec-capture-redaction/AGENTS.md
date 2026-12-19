# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package specifics: redaction must stay conservative — any byte region the walker cannot classify goes through `RedactionPolicy::unparsed`, never kept verbatim. Header walking is hand-written, bounded (≤ 2 VLAN tags, ≤ 4 IPv6 extension headers) and must never panic. No custom cryptography: keyed pseudonyms use RustCrypto `hmac` + `sha2` behind the `pseudonymize` feature.
- Spec: `../../specifications/capture-redaction.md`.
