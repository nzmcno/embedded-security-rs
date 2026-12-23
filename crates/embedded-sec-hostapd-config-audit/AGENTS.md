# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- No type may hold a secret or an SSID. Only `src/secret.rs` rates secrets, and only a rating leaves it. Do not say which example matched or which rule applied.
- Findings carry codes, numbers and names of settings, never text from the input.
- Input that is not understood must give a finding. A value that cannot be read is not the same as a missing one.
- Read a line as the program does (`hostapd/config_file.c`, `src/utils/config.c`, `wpa_supplicant/config_file.c`). List every difference in the README.
- New settings go into exactly one of the lists in `src/field.rs` and `src/names.rs`. New example secrets need a public source. Never add the secret of a real network.
- README advice must not lock out an owner who reaches the device only through this Wi-Fi.
- Update `CHANGELOG.md`, the finding tables in `README.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
