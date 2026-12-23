# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources, no recursion.
- **Do not open the source of dbus (AFL or GPL), GLib or systemd (LGPL), or of dbus-broker after version 37 (GPL).** dbus-broker 37 is Apache-2.0: read it for behaviour, copy nothing. Check the license of the exact version before you open a file.
- No code that connects to a bus or builds a message.
- Findings carry codes, numbers and names of known elements, attributes and limits, never text from the input. That includes names of files.
- An element, attribute or value that is not understood must give a finding. A rule must never disappear in silence. Drop an unknown attribute, not the rule: the rule gets wider, and that is the case to report.
- `xmlparser` does not compare tags, notice repeated attributes or missing ends, or replace entities. `src/xml.rs` does. Keep the tests for each of these.
- A new attribute of rules needs: a place in `src/item.rs` before `Mode`, an entry in `SEND` or `RECEIVE` and in `COMPARED` (`src/rule.rs`), a check in `is_valid`, and the documents.
- Advice in the README must not leave a device without a working bus.
- Update `CHANGELOG.md`, the finding tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
