# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry no text from the files. A `Setting` is an entry of the table, never a name that was read.
- What cannot be judged is a finding, never silence. Do not assume a default of the kernel.
- A rule for `all` and an interface needs a source. Without one use `Rule::Undocumented`.
- Do not open source code of the kernel, procps, BusyBox, systemd, kernel-hardening-checker or `hardhat`. Use the documentation and copy no text.
- Severities must agree with `embedded-sec-uboot-env-audit/src/kernel.rs` where both judge the same thing.
- Do not add instructions for using a weak setting against a device.
- Update `CHANGELOG.md`, `docs/design.md`, the tables in `README.md` and the specification with every change.
