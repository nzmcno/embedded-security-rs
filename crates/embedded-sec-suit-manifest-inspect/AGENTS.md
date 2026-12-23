# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package specifics:
  - Signature verification, execution and creation of manifests stay out of scope. No text may suggest that a signature was verified.
  - What cannot be told is `Unknown`, never "fine". A new command that can fetch, check or set parameters must be handled in `src/flow.rs`.
  - All input goes through `src/cbor.rs`, the only place that slices by decoded lengths.
  - Digests cover the byte string with its header.
  - Finding codes are stable. Add new ones; never rename or reuse one. Recompute `MAX_FINDINGS` when you add one, and extend the table in the specification and the README.
  - Numbers come from the drafts named in the specification. When an RFC appears, compare every number again.
  - Test data is synthetic. Do not copy the examples of the drafts.
