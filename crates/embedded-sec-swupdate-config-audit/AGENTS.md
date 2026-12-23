# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources, no recursion.
- **Do not open the source of SWUpdate (GPL) or libconfig (LGPL).** Use documentation, release notes, advisories and the facts in `../../reports/agent-86.md`. `examples/configuration/swupdate.cfg` may be read, since its header says CC0-1.0. Copy no text or example. A question that only the source answers goes to a person who does not work on this code, and only facts come back.
- **A protection counts only where SWUpdate reads it**, in the form that it accepts, and from the version on that knows it. A name that is known but not read in its place goes into the `ignored` list of `src/setting.rs`, never into the list of places. Without a stated version, a protection that came later does not count.
- What the file cannot show (signatures, version, TLS of the web server, kind of the update server) is stated by the caller. The default is the unsafe case.
- Findings carry codes, numbers and names of known settings, never text from the input. No type that leaves the crate may hold a path, address, name, key, token, password or comment.
- A setting that is judged and cannot be read must give a finding. Never treat it as fine. The same holds for links, includes and variables of a build system.
- Every kind of part that takes a file from the image needs a hash. A new handler in `src/part.rs` needs a source for "works without a file".
- The caller states whether signatures are required. Never conclude it from the text.
- A new version of SWUpdate needs: settings in `src/setting.rs` with their first version, handlers, advisories, `SwupdateVersion::NEWEST_COMPARED`, and the documents that name 2026.12.1.
- Advice in the README must not leave a device that accepts no update.
- Raw strings in tests: `"#RE:` ends an `r#"` string. Use `r##"`.
- Update `CHANGELOG.md`, the finding tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
