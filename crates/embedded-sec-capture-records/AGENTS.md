# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package specifics: format logic follows draft-ietf-opsawg-pcap §4/§5 and the tcpdump.org LINKTYPE registry; never copy libpcap/tcpdump/Wireshark code. Keep the writer allocation-free and the reader zero-copy and bounded (`ReadLimits`). Metadata records must never carry packet bytes.
- Spec: `../../specifications/capture-records.md`.
