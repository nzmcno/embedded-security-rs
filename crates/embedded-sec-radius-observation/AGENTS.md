# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Never add a shared secret as input, verification of authenticators, recovery of passwords or keys, or building of packets.
- Never return or print the value of an attribute. `Raw` in `src/packet.rs` has no `Debug` for that reason.
- Every finding states its basis. Do not present the Internet-Draft as an RFC. When a new revision or the RFC appears, check every section number in `src/finding.rs` and the constant `DRAFT`.
- Do not open or copy code of FreeRADIUS or Wireshark (GPL).
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
