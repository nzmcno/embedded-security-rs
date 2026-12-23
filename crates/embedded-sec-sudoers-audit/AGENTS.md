# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. No recursion, also not for aliases. Bounded resources, and a finding when a bound is reached.
- Findings carry codes, numbers and names from the tables of this crate, never text from the input. Types that hold text get no `Debug`.
- What the crate cannot follow must give a finding, never silence. An unknown version is judged like the worst one, for every finding.
- Say that a program leads to full rights, never how. Do not take entries from collections of misuse techniques.
- A program that leads to full rights has the severity of `ALL` in the same place (`Grant` in `src/judge.rs`). A weak protection never makes a finding worse than no protection.
- Both passes must count global settings in the same way (`Collector` and `Audit::defaults`).
- Tables stay in alphabetical order.
- sudo is under an ISC-style licence, OpenDoas under ISC, sudo-rs under Apache-2.0 OR MIT. Their sources may be read; write the rules in your own words and record what you opened.
- Keep the severities in line with `embedded-sec-account-file-audit`, `embedded-sec-systemd-unit-audit` and `embedded-sec-init-service-audit`.
- Update `CHANGELOG.md`, the finding tables in `README.md` and `THIRD_PARTY_NOTICES.md` with every change.
