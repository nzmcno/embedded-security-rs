# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. A line is read a fixed number of times.
- Findings carry kinds, numbers and counts, never text from the input. `Word` has no `Debug` on purpose.
- An option that is unknown, refused or not judged must give a finding. `Opt::Plain` is only for options without security meaning, or with a limit in the README.
- A rule for one side needs a known role. A default needs `Seen::oldest` or `Seen::newest`, so that an unknown version is judged as the worst one.
- Rules need a source in OpenVPN with the version. OpenVPN is GPL-2.0-only: do not copy or translate code, tables or manual text.
- Split headers of keys with `concat!`. Fixtures are synthetic.
- Advice in the README must not cost an owner the access to the device.
- Update `CHANGELOG.md`, the finding tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
