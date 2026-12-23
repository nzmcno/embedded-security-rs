# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry codes, numbers and option names from `src/file.rs`, never text from the input. `Text`, `Setting` and `Value` must not implement `Debug` or `Display`.
- Do not open libuci (LGPL), netifd, the package files of openwrt/openwrt (GPL) or `ucifer` (GPL). firewall4, uhttpd, rpcd (ISC) and LuCI (Apache-2.0) may be read. If the documentation leaves a case open, add a finding and say so in the README.
- A missing, empty or misunderstood file must give a finding. An unclear value is judged as the less secure alternative, or as the documented default, together with a finding.
- The firewall part follows firewall4. A new option there needs an entry in `src/file.rs`, otherwise it is reported as ignored.
- Update `CHANGELOG.md`, the tables in `README.md`, the specification and `THIRD_PARTY_NOTICES.md` with every change.
