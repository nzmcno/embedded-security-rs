# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- URLs, URIs, names, policy IDs and certificates become enum values where they enter. Never keep, return or print them; report by index.
- No network access, no GetEndpoints request, no login, no list of default passwords.
- There is no verdict "secure". What cannot be judged gives a finding of its own.
- `SecurityPolicy::status` repeats the OPC Foundation's profile page of a given date. Change it only after reading the page again, and change the date in code, README and specification with it.
- Severities are the crate's own judgement and are labelled so.
- Paraphrase the specification; do not copy its text. Fixtures are synthetic: host names under `.test`, URIs `urn:example:...`.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
