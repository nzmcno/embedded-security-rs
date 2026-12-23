# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package specifics:
  - Never add a function that answers a revocation question with a `bool` or an `Option`. Every new reason to distrust an answer becomes a `Caveat`, and `Lookup::NotListed` stays reachable only with an empty caveat set.
  - Signature verification stays out of scope.
  - All input goes through `Reader` in `src/der.rs`, the only place that slices by decoded lengths.
  - Finding codes are stable. Add new ones; never rename or reuse one.
  - New OIDs go into `src/oid.rs` and into its constants-to-arcs test table.
