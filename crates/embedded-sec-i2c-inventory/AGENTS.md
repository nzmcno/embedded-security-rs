# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package-specific rules:
  - Never make a full address sweep the default; keep `BusRiskAcknowledgement` mandatory for it.
  - Never probe reserved addresses (0x00–0x07, 0x78–0x7F) and validate allowlists before any bus operation.
  - The adapter only checks presence. Do not add register writes, bus "fuzzing", or anything that changes device configuration.
  - No ESP-specific types; stay generic over `embedded_hal::i2c::I2c`.
  - Mock tests must call `.done()` on every `embedded-hal-mock` mock.
