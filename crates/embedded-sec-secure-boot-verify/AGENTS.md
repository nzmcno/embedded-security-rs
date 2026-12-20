# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- **No custom cryptography.** RSA/PSS/MGF1, ECDSA and SHA-256 must come from RustCrypto (`rsa`, `p256`, `sha2`); constant-time comparison from `subtle`. This crate only adapts byte order, layout and policy.
- Keep the crate self-contained: no path dependency on `embedded-sec-secure-boot-block`.
- Never invent signature known-answers: use published vectors (Wycheproof) re-encoded with `assemble_*`, and cite tcIds.
- Respect the MSRV pins in `Cargo.toml` (rsa 0.9, p256 0.13, sha2 0.10, zeroize < 1.9).
- Do not read GPL esptool/espsecure; ESP-IDF (Apache-2.0) may be consulted for facts with file/line/tag citations.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
