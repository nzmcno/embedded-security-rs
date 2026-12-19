# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources (`Limits`, `MAX_IF`).
- pcapng only; classic pcap belongs to `embedded-sec-capture-records`.
- Never expose Decryption Secrets Block contents; keep `Debug` redaction of packet data, option values, NRB records and unknown bodies.
- Parser state must only change after a block validated completely.
- Cite `draft-ietf-opsawg-pcapng` sections and paraphrase; never copy draft text or GPL code (Wireshark, libpcap).
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
