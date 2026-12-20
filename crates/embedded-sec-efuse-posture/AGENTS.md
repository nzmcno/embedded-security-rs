# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Every field-table row must cite the ESP-IDF CSV (tag/commit) it came from; when updating to a newer ESP-IDF, re-verify every row and the `WR_DIS`/`RD_DIS` mappings, and record the new tag and file hash.
- Findings describe observed configuration and its risk only. Do not add eFuse programming, burn commands, or any guidance on bypassing or attacking eFuse protections.
- Do not read esptool/espefuse/espsecure source (GPL-2.0).
- Finding codes `EFP-NNN` are stable: never renumber or reuse; append new codes.
