# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package-specific rules:
  - This crate records what authorized tooling reported. Never add probing, connecting, scanning or banner grabbing here.
  - Every record must keep a non-empty `AuthorizationRef`; do not add constructors that bypass it.
  - Banner/product/version bytes are hostile input: keep them bounded, escaped on export and redacted in `Debug`.
  - Keep storage sorted by `ServiceKey`; diff and export rely on it.
