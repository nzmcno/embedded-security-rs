# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package specifics:
  - BSSIDs and SSIDs are personal data. Never add a `Debug`/`Display` that prints a full BSSID or SSID content for `Bssid`, `Ssid`, `ApEntry` or `Inventory`. Full values leave only through `octets()`, `as_bytes()` or an explicit `BssidMask::Full`/`SsidExport::Full` export.
  - No custom cryptography: pseudonyms use RustCrypto `hmac` + `sha2`. Keep the domain labels versioned (`/v1`); changing the construction requires a new label.
  - Do not bump `hmac`/`sha2`/`zeroize` past the documented caps without raising the MSRV (see `docs/design.md`).
  - Entries must stay sorted by BSSID; `search`, `insert_at`, `remove_at` and `expire` rely on it.
  - Fixtures: synthetic locally administered addresses (`02:00:00:..`) and synthetic SSIDs only.
