# Design

See `../../../specifications/config-audit.md` (authoritative spec).

## Problem

Evaluate typed configuration against data-driven security rules on-device or offline,
without heap, without leaking secret values.

## Non-goals

Kconfig language, built-in policies, eFuse/NVS readers, password strength estimation.

## Evidence of gap (links, date checked)

2026-12-19, crates.io API: `nom-kconfig` 0.13.0 (Kconfig language parser, MIT),
`kconfirm-lib` 0.9.1 (GPL-2.0-only, Kconfig static analysis), `kconfig` 0.1.0 (KDE),
`config-lib` 1.5.0 (std loader). None evaluates typed values against value-free,
table-driven policy in no_std. Absence in search is not proof of absence.

## Public API

`ConfigValue`/`ConfigEntry`/`ConfigTable` → `Rule` (`const fn new`) + `Check` →
`evaluate` → `FindingSink` (`FindingBuffer<N>`). `parse_sdkconfig_line` /
`parse_sdkconfig` produce entries. `write_finding_json` / `write_entry_json` export.

## Input/output formats

See spec (`sdkconfig` table in `src/sdkconfig.rs` module docs).

## Invariants

- Findings borrow only rule data (`'r`), so they cannot outlive or reveal config data.
- `ConfigValue` Debug prints lengths for `Str`/`Bytes`/`Unquoted`; sensitive entries print `<redacted>`.
- One finding per violated rule; evaluation order = rule order.

## Resource limits (estimates)

See README. No recursion; loops bounded by rule/entry counts and input length.

## Error model

`ConfigError`, `RuleError {index, kind}`, `SdkconfigError {line, kind}`; all Copy,
`#[non_exhaustive]`, Display + `core::error::Error`.

## Dependencies and features

`subtle` (no default features). `alloc`/`std` reserved.

## Threat model

Config values may be secrets: never copied into findings, Debug or export (when
sensitive). Adversarial sdkconfig text is bounded (line length, line count, scratch,
table capacity). Known-default comparison is constant time per candidate; only lengths
leak. Rules are trusted caller data but `validate_rules` catches malformed tables.

## Open questions

- Conditional rules (`when KEY == value`) would let JTAG rules depend on secure boot state.
- Should repeated keys produce a dedicated finding? They are only counted (`SdkconfigStats::repeated`).
- Should `Equals`/`OneOf` on entries marked sensitive use constant-time comparison too?
