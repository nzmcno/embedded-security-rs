# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.

## Package notes

- `write_to` must call `validate` before the first write. A new field needs its check there, not in `emit`.
- Every new SPDX field goes through `single_line`, or through `delimited_text` if the specification says it may span lines.
- Never generate a timestamp, UUID or namespace. Keep caller order.
- Do not add a format version or field without updating `specifications/sbom-export.md`.
