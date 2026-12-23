# Agent instructions for this package

Experimental. Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry codes, numbers and names from this crate's own tables, never text from the input. `Source` and the types in `src/table.rs` get no `Debug`.
- A finding about a secret says nothing about its length beyond "shorter than recommended", and nothing about its characters. No cracking and no word lists. Published secrets are stored as fingerprints.
- What the crate cannot judge (unknown name, word or value, further file, full table) must give a finding, never silence.
- strongSwan, Libreswan and Openswan are under the GPL. Take facts from docs.strongswan.org, the manual pages and RFCs only. Do not open the source code, the example configurations, the tests or the scripts. Copy no text.
- State for each default the version for which it holds. Without a version, the worst default counts.
- Every algorithm in a list counts. Never judge only the first.
- Work grows with references: every walk over inherited sections needs a limit (`INHERITED`, `PAIRS`).
- Update `CHANGELOG.md`, the finding tables in `README.md` and `THIRD_PARTY_NOTICES.md` with every change.
