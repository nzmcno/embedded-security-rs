# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| serde | optional (`serde` feature), derive only | `1` (local source inspected: 1.0.230) | MIT OR Apache-2.0 | https://github.com/serde-rs/serde | 2026-12-19, crates.io metadata; local registry copy present |
| proptest | dev-dependency | `1` (local source inspected: 1.12.0) | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-19, local Cargo.toml |
| serde_json | dev-dependency (test oracle) | `1` | MIT OR Apache-2.0 | https://github.com/serde-rs/json | 2026-12-19 (reviewer-12): local registry copies 1.0.154 and 1.0.157 present; `Cargo.toml` `license = "MIT OR Apache-2.0"`, `rust-version = "1.71"`. Exact resolved version not pinned |

No code was copied from any dependency or tool.

Specifications consulted (cited, not copied):

- RFC 8259, The JavaScript Object Notation (JSON) Data Interchange Format, section 7 (Strings) — escaping rules.
- SARIF 2.1.0 (OASIS) and OCSF — consulted only as future mapping targets; nothing implemented.
