# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.

## Package specifics

- Specification: `../../specifications/arp-observation.md`.
- Passive analysis only. Never add code that builds and sends ARP traffic (no probing, no replies, no "counter-poisoning"). `ArpPacket::to_bytes` exists only for fixtures and round-trip tests.
- Keep findings phrased as observations ("inconsistent mapping observed"), not attributions.
- The parser must stay dependency-free and panic-free; the fuzz target in `fuzz/` covers it.
