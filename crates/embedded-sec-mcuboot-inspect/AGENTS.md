# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Never call an image "valid", "verified" or "secure". The best statement is "signature present".
- `Signing` must be `Undetermined` whenever the records were not read to the end.
- Walk the records exactly as `tlv.c` of the cited MCUboot release does. List every difference in `README.md`.
- Never print or return record contents or trailer key bytes. Exceptions: security counter, dependency, decompressed size, marker for pure signatures.
- Take format facts from MCUboot (Apache-2.0) and cite release, file and line.
- Finding codes are stable: add new ones, never rename. Keep `MAX_FINDINGS` at or above the bound in `docs/design.md`.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
