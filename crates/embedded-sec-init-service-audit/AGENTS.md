# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Findings carry no text from the files. Do not add a program name, user or port to a finding.
- What cannot be judged is a finding, never silence. Add a program to the quiet list only if it cannot give access to the device.
- Do not read or copy source code of BusyBox, procd, sysvinit or GNU inetutils. Use their documentation. The inetd programs of NetBSD, OpenBSD and FreeBSD may be read.
- Do not add instructions for getting access to a device.
- Update `CHANGELOG.md`, `docs/design.md`, the tables in `README.md` and the specification with every change.
