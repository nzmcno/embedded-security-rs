# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.

## Package specifics

- Specification: `../../specifications/ndp-observation.md`.
- Passive analysis only. Never add APIs that build or send ND messages (no RA/NA injection, no "RA-Guard" by counter-advertisement, no DAD interference). `icmpv6_checksum` computes a checksum over supplied bytes for verification and fixtures only.
- Implement from IETF RFCs only (4861, 4443, 4862, 4191, 8106, 8781, 8910, 6105, 6980, 7113, 8200). Do not consult or copy arpwatch, ndpmon, Wireshark or smoltcp source.
- MSRV 1.81: do not use `Ipv6Addr::is_unicast_link_local` (1.84) or other later APIs; keep the local helpers in `src/addr.rs`.
- Keep findings phrased as observations, not attributions. Keep `Debug` of DNSSL names, captive-portal URIs and raw options length-only.
- Fixtures: 2001:db8::/32, fe80::/10, locally administered MACs 02:00:00:00:00:xx only.
