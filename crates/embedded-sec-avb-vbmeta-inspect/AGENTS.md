# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package specifics:
  - Signature verification, signing and patching of images stay out of scope. No text may suggest that a signature was verified.
  - A missing or unreadable structure is an error, never an empty report.
  - `src/bytes.rs` is the only place that slices by numbers from the input.
  - No text from the image in `Debug`, errors or findings. `PartitionName` prints a name only through `Display`.
  - Finding codes are stable. Add new ones, never rename or reuse one. Keep the list in `src/finding.rs` sorted by severity, and update the count in its test, the tables in the specification and the README.
  - Advice in the README must be safe for devices in the field: a rollback index cannot be lowered again.
  - Do not open the source code of U-Boot (GPL-2.0). Copy nothing from AOSP. Store digests of test keys, not the keys.
  - Test data is synthetic.
