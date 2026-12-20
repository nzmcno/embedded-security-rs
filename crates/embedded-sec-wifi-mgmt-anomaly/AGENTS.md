# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
- Package specifics:
  - Strictly receive-only. Never add APIs that construct, serialize, inject or transmit frames (no deauthentication, containment or "active response" helpers). Tests build frames as plain byte arrays only.
  - Never copy from GPL tools (Kismet, Wireshark, aircrack-ng). Work from public IEEE/vendor documentation and cite clause numbers.
  - MAC addresses and SSIDs are personal data: no `Debug`/`Display` may print more than the first three octets of an address or any SSID byte. Findings reference allowlisted networks by index.
  - Keep `ieee80211` out (MSRV 1.87, frame builders) unless the MSRV policy changes; if added, put it behind an optional feature.
  - Detection rules are heuristics; label new ones as such in `FindingKind` docs and give a stable `WMA-0xx` code (never reuse a code).
  - Eviction (LRU, ties → smallest address) and expiry must stay deterministic.
