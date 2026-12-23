# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. No recursion, also not for nested texts. Bounded resources, and a finding when a bound is reached.
- Findings carry codes, numbers and names from the tables of this crate, never text from the input. Types that hold text get no `Debug`.
- What the crate cannot follow must give a finding, never silence. An unknown cron program is judged like the worst one, for every finding.
- A usual crontab of a distribution must give neither High nor Medium (`tests/typical.rs`).
- Say that a line is dangerous, never how it is misused.
- The list of writable places is that of `embedded-sec-sudoers-audit`, with `/mnt` added. Keep the severities in line with it, `embedded-sec-init-service-audit` and `embedded-sec-systemd-unit-audit`.
- Tables stay in alphabetical order. A letter has one meaning in the options of a program (`options_have_one_meaning`).
- Do not open the source of BusyBox, dcron, fcron, of anacron in cronie, or `database.c` in the cron of Debian. They are under the GPL, at least in part. The rest of cronie and of Vixie cron may be read; write the rules in your own words and record what you opened.
- Update `CHANGELOG.md`, the finding tables in `README.md` and `THIRD_PARTY_NOTICES.md` with every change.
