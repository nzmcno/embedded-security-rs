# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.

## Package specifics

- Specification: `../../specifications/network-flow-summary.md`.
- Core (`key`, `record`, `table`, `top`) has zero dependencies and must stay that way.
- `bridge.rs` is the only file that may name `etherparse` types; it is compiled only with the `etherparse` feature. Re-verify every etherparse API against docs.rs before bumping the version requirement.
- Preserve the accounting invariant documented on `FlowTable` (active + overflow + handed-out == totals) and its property test in `tests/flow_table.rs`.
