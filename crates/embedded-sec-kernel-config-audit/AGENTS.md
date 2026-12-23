# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry no text from the file. The command line can contain passwords.
- A missing option is never silently fine and never simply "off". Give a `MissingReason`.
- An option needs a source for its name, its first and last mainline version and its architectures. Compare the Kconfig files of neighbouring releases.
- Do not open or copy kernel-hardening-checker (GPL-3.0), its rule files or programs generated from them. The kernel and the page of the Kernel Self Protection Project are GPL-2.0: facts only, no text, no lists.
- Keep `src/arguments.rs` in agreement with `embedded-sec-uboot-env-audit` and `src/kernel.rs` of `embedded-sec-device-tree-audit`.
- Do not describe how a weak setting is used for an attack.
- Update `CHANGELOG.md`, `docs/design.md`, the tables in `README.md` and the specification with every change.
