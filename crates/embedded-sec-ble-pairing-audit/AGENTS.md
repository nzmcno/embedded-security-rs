# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Never decode, store, compare, print or export the data of key-bearing SMP PDUs (0x03, 0x04, 0x06–0x0A, 0x0C, 0x0D). `SmpPdu::Withheld` carries kind + length only; do not add payload fields or accessors. No pairing initiation, PDU crafting for transmission, or key recovery features.
- Association-model, method and level rules must cite Core Vol 3 Part H / Part C sections; paraphrase, do not copy specification text.
- Fixtures are synthetic byte arrays only; no real captures or device addresses.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
